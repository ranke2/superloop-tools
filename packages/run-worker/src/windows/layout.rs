//! Windows sibling of the worker tree.
//!
//! Every row is created below the held loop home, without following a link, and carries
//! its own access rule from its first moment. The owner owns every row. The loop reads the
//! tree except the clone and the harness directories, which are private to the owner and
//! the worker as on Unix. The worker reads its brief, settings and identity and cannot
//! replace them, and it writes the clone, the harness directories and its run directory
//! only.
//!
//! These are the entries of the loop's own identity. They bound no process of the loop: it
//! runs under the owner's account, and every row gives the owner full access. Only the
//! worker is bound, because its container needs an entry of its own.
//!
//! In the area of the entry service a row takes its rule from the area and adds the entry of
//! the worker alone. The owner's account then has no entry, so the owner's other programs
//! and other loops do not reach the row. The loop holds every row completely by its mark.
//!
//! The worker's right to write a directory includes deleting and moving that directory
//! itself, which Unix leaves to the owner of its parent. The rule of `launch.env` keeps its
//! bytes, not its path. A launcher therefore holds the clone, the harness directories and
//! the run directory, each as a [`Dir`], for as long as the worker runs.
//!
//! The rules name the worker by the identity of its run, which no other preparation
//! shares. A confined start therefore needs no further grant on these rows, and it refuses
//! a grant that repeats an entry of a row. Whether a confined worker reaches the rows of an
//! area is unmeasured: the account behind it is admitted there by the mark alone.

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, ObservedRule, Reach, Rights, create_dir_with, observed,
    verify_exact, verify_inherits_area, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::{Principal, Role, owner_and_host};
use superloop_cli_common::platform::publish::stage as write_new;

use super::store::{
    Place, access_failure, admit_lane, create_in_area, dir_failure, identity_failure, on_object,
    owner, publish_failure, stage_in_area,
};
use crate::error::WorkerError;

/// Evidence that the worker holds a copy of the charter, where Unix links it: a later
/// change of the charter does not reach a worker that was already launched.
pub const CHARTER_EVIDENCE: &str = "charter=copied";

/// The directories that the harness writes below the worker's home, parents first.
pub const HARNESS_CHILDREN: [&str; 11] = [
    ".claude/projects",
    ".claude/todos",
    ".claude/statsig",
    ".claude/shell-snapshots",
    ".run",
    ".config",
    ".cache",
    ".cache/tmp",
    ".local",
    ".local/share",
    ".local/state",
];

/// The identities that every worker tree of one loop names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopPrincipals {
    /// The person who runs the launcher and owns every row.
    pub owner: Principal,
    /// The processes that entered the loop.
    pub loop_members: Principal,
}

impl LoopPrincipals {
    /// Derive the identities that are known before a slot is claimed.
    ///
    /// A result shows neither that an entry service issues the loop identity nor that this
    /// process carries it. The commands ask for the entry first; a caller outside of one asks
    /// [`loop_home::require_entry_service`].
    ///
    /// # Errors
    ///
    /// Returns status two for a name that fits no identity, and with
    /// `identity-strength-insufficient` where the platform layer registers no form of the
    /// loop identity.
    pub fn derive(loop_name: &str) -> Result<Self, WorkerError> {
        let subject = format!("worker tree of loop {loop_name}");
        Ok(Self {
            owner: owner(&subject)?,
            loop_members: Principal::for_role(loop_name, Role::Loop)
                .map_err(|error| identity_failure(&subject, &error))?,
        })
    }

    /// The rule of a row that the loop reads and only the owner writes.
    fn loop_reads(&self) -> AccessPolicy {
        AccessPolicy::owner_and_readers(self.owner.clone(), self.loop_members.clone())
    }
}

/// The identities that the rules of one worker tree name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principals {
    /// The identities that all trees of the loop share.
    pub common: LoopPrincipals,
    /// The worker of one run.
    pub worker: Principal,
}

impl Principals {
    /// Derive the identities of one loop and one [`super::store::run_name`], which show as
    /// little as those of [`LoopPrincipals::derive`].
    ///
    /// # Errors
    ///
    /// Returns status two for a name that fits no identity, and with
    /// `identity-strength-insufficient` where the platform layer registers no form of the
    /// loop identity.
    pub fn derive(loop_name: &str, run: &str) -> Result<Self, WorkerError> {
        let subject = format!("worker tree of loop {loop_name}");
        Ok(Self {
            worker: Principal::for_role(loop_name, Role::Run(run))
                .map_err(|error| identity_failure(&subject, &error))?,
            common: LoopPrincipals::derive(loop_name)?,
        })
    }
}

/// Whom a row names besides the owner, who holds everything. A process of the loop runs under
/// the owner's account and therefore reaches every row, whatever the loop's entry states.
///
/// A row in the area of the entry service differs from the rule of the area by the entry of
/// the worker alone; the entries of the loop are contained in what its mark holds there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Shared by all lanes: the loop passes through without listing.
    LoopPasses,
    /// Shared by all lanes: the loop reads.
    LoopReads,
    /// The loop and the worker read.
    WorkerReads,
    /// The worker writes, also in what is created below later. The loop has no entry.
    WorkerOwns,
    /// The loop reads and the worker writes, also in what is created below later.
    WorkerReports,
}

impl Rule {
    /// Whether all lanes use the row, so that an earlier one can have created it.
    const fn shared(self) -> bool {
        matches!(self, Self::LoopPasses | Self::LoopReads)
    }

    /// The one entry that a row adds to the rule of an area.
    ///
    /// The worker's container needs it, because the area names no container. Without it the
    /// worker could neither read what describes it nor write its own leaves.
    fn worker_entry(self, principals: &Principals) -> Option<AccessEntry> {
        let (rights, reach) = match self {
            Self::LoopPasses | Self::LoopReads => return None,
            Self::WorkerReads => (Rights::Read, Reach::Object),
            Self::WorkerOwns | Self::WorkerReports => (Rights::Modify, Reach::Subtree),
        };
        Some(AccessEntry {
            principal: principals.worker.clone(),
            rights,
            reach,
        })
    }

    /// The complete rule that a row outside of an area is created with and compared to.
    fn policy(self, principals: &Principals) -> Result<AccessPolicy, AccessError> {
        let common = &principals.common;
        let owner = common.owner.clone();
        let loop_members = common.loop_members.clone();
        let worker = principals.worker.clone();
        Ok(match self {
            Self::LoopPasses => AccessPolicy::traverse(owner, loop_members),
            Self::LoopReads => common.loop_reads(),
            Self::WorkerReads => AccessPolicy::public_read(owner, [loop_members, worker]),
            Self::WorkerOwns => AccessPolicy::owner_and_writer(owner, worker).for_subtree(),
            Self::WorkerReports => common.loop_reads().for_subtree().with_entry(AccessEntry {
                principal: worker,
                rights: Rights::Modify,
                reach: Reach::Subtree,
            })?,
        })
    }
}

/// What a row is. Windows gives links no rule of their own, so no row is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A directory.
    Directory,
    /// A file with exact bytes.
    File(String),
}

impl Node {
    const fn kind(&self) -> Kind {
        match self {
            Self::Directory => Kind::Directory,
            Self::File(_) => Kind::File,
        }
    }
}

/// One row of the layout table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutRow {
    /// Path of the row below the loop home.
    pub path: PathBuf,
    /// What the row is.
    pub node: Node,
    /// Who reaches the row.
    pub rule: Rule,
}

/// What `launch` records beside the run directory for a later waiter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchEnv {
    /// The driver word.
    pub driver: String,
    /// The model the driver runs.
    pub model: String,
    /// The effort the driver runs.
    pub effort: String,
    /// Seconds the child may run.
    pub budget: u64,
    /// The launch instant in UTC.
    pub started: String,
}

impl LaunchEnv {
    /// Return the record's exact bytes, one assignment per line, as on Unix.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "DRIVER={}\nMODEL={}\nEFFORT={}\nBUDGET={}\nSTARTED={}\n",
            self.driver, self.model, self.effort, self.budget, self.started
        )
    }
}

/// The subcommand that creates rows, with the content that only it knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The tree and the brief.
    Prepare {
        /// The brief copied beside the clone.
        brief: String,
    },
    /// The settings, the identity and the run directory.
    Launch {
        /// The estate tree that the identity file names.
        estate: PathBuf,
        /// The text of [`read_charter`].
        charter: String,
        /// The configured absolute private Claude adapter path.
        claude_hook: PathBuf,
        /// What a later waiter reads.
        record: LaunchEnv,
    },
}

/// Where one lane's tree goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    /// The loop's home.
    pub home: Place,
    /// The loop's registry name.
    pub loop_name: String,
    /// The lane name.
    pub lane: String,
    /// The slot of the lane's row in the run table.
    pub slot: u32,
}

impl Placement {
    fn lane_row(&self) -> PathBuf {
        Path::new("worker-homes").join(&self.lane)
    }

    fn run_row(&self) -> PathBuf {
        Path::new("runs").join(self.slot.to_string())
    }

    /// Return the lane's own tree.
    #[must_use]
    pub fn lane_dir(&self) -> PathBuf {
        self.home.join(self.lane_row())
    }

    /// Return the lane's clone.
    #[must_use]
    pub fn clone_dir(&self) -> PathBuf {
        self.lane_dir().join("clone")
    }

    /// Return the worker's home.
    #[must_use]
    pub fn worker_home(&self) -> PathBuf {
        self.lane_dir().join("home")
    }

    /// Return the lane's run directory.
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        self.home.join(self.run_row())
    }

    /// Return the run table.
    #[must_use]
    pub fn table(&self) -> Place {
        self.home.below(r"runs\table.tsv")
    }

    /// Return the monitor's lock.
    #[must_use]
    pub fn lock(&self) -> PathBuf {
        self.lane_dir().join("monitor.lock")
    }

    /// Return the worker rubric the identity file names.
    #[must_use]
    pub fn rubric(&self) -> PathBuf {
        self.home
            .join("shared")
            .join("permissions")
            .join("domain.md")
    }

    /// Return the identity file's exact bytes. It names the slot and the role in the place
    /// of the Unix account numbers.
    fn identity_env(&self, estate: &Path) -> Result<String, WorkerError> {
        Ok(format!(
            "LANE={}\nLOOP={}\nWORKER_SLOT={}\nROLE=worker\nRUN_DIR={}\nRUBRIC={}\nESTATE={}\n",
            self.lane,
            self.loop_name,
            self.slot,
            text(&self.run_dir())?,
            text(&self.rubric())?,
            text(estate)?
        ))
    }
}

pub(super) fn text(path: &Path) -> Result<&str, WorkerError> {
    path.to_str().ok_or_else(|| {
        WorkerError::usage(format!(
            "name-not-representable: the path is not Unicode text: {}",
            path.display()
        ))
    })
}

/// Return the settings file registering the classifier hook.
///
/// The harness passes the command to a shell of its choice. The adapter's path is therefore
/// written with forward slashes and without quoting, which POSIX shells and `PowerShell`
/// read as the same word: a POSIX quotation would be an error in `PowerShell`, and a hook
/// that does not start does not deny.
fn settings_json(claude_hook: &Path) -> Result<String, WorkerError> {
    let hook = text(claude_hook)?.replace('\\', "/");
    let plain = |character: char| character.is_alphanumeric() || "/:._-".contains(character);
    if !claude_hook.is_absolute() || !hook.chars().all(plain) {
        return Err(WorkerError::host_unsupported(
            "worker-run launch",
            &format!(
                "an absolute Claude adapter path that every shell reads as one word, found {}",
                claude_hook.display()
            ),
        ));
    }
    let command = format!("{hook} pre-tool-use");
    let document = serde_json::json!({"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":command}]}]}});
    Ok(format!("{document}\n"))
}

/// Read the worker charter of an estate tree without following a link below its root.
///
/// # Errors
///
/// Returns a status-four refusal for an absent or linked charter, and a runtime failure
/// when it cannot be read as UTF-8 text.
pub fn read_charter(estate: &Path) -> Result<String, WorkerError> {
    let subject = format!("worker charter of {}", estate.display());
    let mut file = Dir::open_root_with(estate, Access::Traverse)
        .and_then(|root| root.open_file(Path::new("charters/worker.md"), Access::Read))
        .map_err(|error| match error {
            DirError::NotFound => WorkerError::refusal(format!("no {subject}")),
            error => dir_failure(&subject, &error),
        })?;
    let mut charter = String::new();
    file.read_to_string(&mut charter)
        .map_err(|error| WorkerError::runtime(format!("{subject}: {error}")))?;
    Ok(charter)
}

/// Produce the rows that one stage creates, parents first.
///
/// # Errors
///
/// Returns a status-two refusal for a lane name, a path or an adapter that the rows cannot
/// carry.
pub fn layout_plan(placement: &Placement, stage: &Stage) -> Result<Vec<LayoutRow>, WorkerError> {
    admit_lane(&placement.lane)?;
    let lane = placement.lane_row();
    let worker_home = lane.join("home");
    let directory = |path, rule| LayoutRow {
        path,
        node: Node::Directory,
        rule,
    };
    let file = |path, bytes| LayoutRow {
        path,
        node: Node::File(bytes),
        rule: Rule::WorkerReads,
    };
    Ok(match stage {
        Stage::Prepare { brief } => {
            let mut rows = vec![
                directory(PathBuf::from("worker-homes"), Rule::LoopPasses),
                directory(lane.clone(), Rule::WorkerReads),
                directory(lane.join("clone"), Rule::WorkerOwns),
                directory(worker_home.clone(), Rule::WorkerReads),
                directory(worker_home.join(".claude"), Rule::WorkerReads),
            ];
            rows.extend(
                HARNESS_CHILDREN
                    .iter()
                    .map(|child| directory(worker_home.join(child), Rule::WorkerOwns)),
            );
            rows.extend([
                file(lane.join("brief.md"), brief.clone()),
                directory(PathBuf::from("runs"), Rule::LoopReads),
            ]);
            rows
        }
        Stage::Launch {
            estate,
            charter,
            claude_hook,
            record,
        } => {
            let settings = worker_home.join(".claude");
            vec![
                file(settings.join("settings.json"), settings_json(claude_hook)?),
                file(settings.join("CLAUDE.md"), charter.clone()),
                file(lane.join("identity.env"), placement.identity_env(estate)?),
                file(lane.join("monitor.lock"), String::new()),
                directory(placement.run_row(), Rule::WorkerReports),
                file(placement.run_row().join("launch.env"), record.text()),
            ]
        }
    })
}

/// The refusal of every launch. The loop's sign-in is neither linked nor copied into a
/// worker's home, because it holds the secret that renews it.
#[must_use]
pub fn sign_in_refusal() -> WorkerError {
    WorkerError::host_unsupported(
        "worker-run launch",
        "a projection of the sign-in without its renewal secret",
    )
}

/// Create the loop's `runs` directory, or take over one with exactly its rule, and name the
/// run table in it.
///
/// This comes before the first claim: the claim needs the directory for its lock, and
/// [`install`] needs the run name that follows from the claim.
///
/// # Errors
///
/// Returns a status-four refusal for a link or a foreign rule, a status-two refusal for
/// storage that cannot carry the tree, and a runtime failure otherwise.
pub fn ensure_run_tree(home: &Place, common: &LoopPrincipals) -> Result<Place, WorkerError> {
    let runs = home.below("runs");
    let subject = format!("run tree {}", runs.display());
    let held = hold_home(home, common)?;
    if let Some(mark) = home.mark() {
        let name = OsStr::new("runs");
        if !create_in_area(&held, name, Kind::Directory, mark, None, &subject)? {
            held.open_dir(Path::new(name), Access::Traverse)
                .map_err(AccessError::from)
                .and_then(|found| verify_inherits_area(found.as_handle(), mark))
                .map_err(|error| access_failure(&subject, &error))?;
        }
        return Ok(runs.below("table.tsv"));
    }
    let rule = common.loop_reads();
    match create_dir_with(&held, OsStr::new("runs"), &rule) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => held
            .open_dir(Path::new("runs"), Access::Traverse)
            .map_err(AccessError::from)
            .and_then(|found| verify_exact(found.as_handle(), &rule)),
        outcome => outcome.map(|_created| ()),
    }
    .map_err(|error| access_failure(&subject, &error))?;
    Ok(runs.below("table.tsv"))
}

/// Create the rows of one stage below the loop home.
///
/// `worker-homes` and `runs` can exist with exactly their rule. Every other row must be
/// absent: a lane tree or a run directory that is still there belongs to an earlier run,
/// whose worker its rules name. A failure leaves the rows that were created before it.
///
/// # Errors
///
/// Returns [`sign_in_refusal`] for [`Stage::Launch`] before anything is created. Returns a
/// status-two refusal for a name or storage that cannot carry the tree, a status-four
/// refusal for a link, a foreign rule or a taken name, and a runtime failure otherwise.
pub fn install(
    placement: &Placement,
    principals: &Principals,
    stage: &Stage,
) -> Result<(), WorkerError> {
    if matches!(stage, Stage::Launch { .. }) {
        return Err(sign_in_refusal());
    }
    create_rows(placement, principals, stage)
}

/// Create the rows without the refusal of [`install`]. A launch asks for the sign-in first.
pub(super) fn create_rows(
    placement: &Placement,
    principals: &Principals,
    stage: &Stage,
) -> Result<(), WorkerError> {
    let rows = layout_plan(placement, stage)?;
    let ground = Ground::hold(placement, principals)?;
    rows.iter().try_for_each(|row| ground.create(row))
}

/// Check before a worker starts that every prepared row carries exactly its rule.
///
/// In an area the rule of a new row is made once more for each comparison, on an empty object
/// in the loop home that is removed again. The caller holds the lifetime lock of the lane,
/// which names that object.
///
/// # Errors
///
/// Returns a status-four refusal for a changed rule or a link, and a runtime failure for an
/// absent row.
pub fn verify_prepared(placement: &Placement, principals: &Principals) -> Result<(), WorkerError> {
    let prepared = Stage::Prepare {
        brief: String::new(),
    };
    let rows = layout_plan(placement, &prepared)?;
    let ground = Ground::hold(placement, principals)?;
    rows.iter().try_for_each(|row| ground.verify(row))
}

/// Hold the loop home, once only its owner, the loop and the host can replace its entries.
fn hold_home(home: &Place, common: &LoopPrincipals) -> Result<Dir, WorkerError> {
    let subject = format!("loop home {}", home.display());
    let host = owner_and_host().map_err(|error| identity_failure(&subject, &error))?;
    let trusted = [&host[..], std::slice::from_ref(&common.loop_members)].concat();
    let home = home
        .open(Access::Write)
        .map_err(|error| access_failure(&subject, &error))?;
    verify_only_trusted_can_replace(home.as_handle(), &trusted)
        .map_err(|error| access_failure(&subject, &error))?;
    Ok(home)
}

fn subject(row: &LayoutRow) -> String {
    format!("worker tree row {}", row.path.display())
}

/// The held loop home with what the rules of the rows below it need.
struct Ground<'a> {
    home: Dir,
    /// The mark of the loop when the home lies in its area.
    mark: Option<&'a Principal>,
    principals: &'a Principals,
    lane: &'a str,
}

impl<'a> Ground<'a> {
    fn hold(placement: &'a Placement, principals: &'a Principals) -> Result<Self, WorkerError> {
        Ok(Self {
            home: hold_home(&placement.home, &principals.common)?,
            mark: placement.home.mark(),
            principals,
            lane: &placement.lane,
        })
    }

    fn create(&self, row: &LayoutRow) -> Result<(), WorkerError> {
        let subject = subject(row);
        let (Some(parent), Some(name)) = (row.path.parent(), row.path.file_name()) else {
            return Err(WorkerError::refusal(format!(
                "{subject}: the row has no name"
            )));
        };
        let below;
        let parent = if parent.as_os_str().is_empty() {
            &self.home
        } else {
            below = self
                .home
                .open_dir(parent, Access::Write)
                .map_err(|error| dir_failure(&subject, &error))?;
            &below
        };
        if let Some(mark) = self.mark {
            let worker = row.rule.worker_entry(self.principals);
            let worker = worker.as_ref();
            return match &row.node {
                Node::File(bytes) => {
                    stage_in_area(parent, name, bytes.as_bytes(), mark, worker, &subject)
                }
                Node::Directory => {
                    if create_in_area(parent, name, Kind::Directory, mark, worker, &subject)? {
                        Ok(())
                    } else if row.rule.shared() {
                        self.verify(row)
                    } else {
                        Err(dir_failure(&subject, &DirError::AlreadyExists))
                    }
                }
            };
        }
        let policy = row
            .rule
            .policy(self.principals)
            .map_err(|error| access_failure(&subject, &error))?;
        match &row.node {
            Node::Directory => match create_dir_with(parent, name, &policy) {
                Ok(_created) => Ok(()),
                Err(AccessError::Dir(DirError::AlreadyExists)) if row.rule.shared() => {
                    self.verify(row)
                }
                Err(error) => Err(access_failure(&subject, &error)),
            },
            Node::File(bytes) => write_new(parent, name, bytes.as_bytes(), &policy)
                .map_err(|error| publish_failure(&subject, &error)),
        }
    }

    fn verify(&self, row: &LayoutRow) -> Result<(), WorkerError> {
        let kind = row.node.kind();
        let worker = row.rule.worker_entry(self.principals);
        let expected = match (self.mark, &worker) {
            (Some(mark), Some(entry)) => Some(self.rule_of_new_row(kind, mark, entry)?),
            _ => None,
        };
        on_object(
            &self.home,
            &row.path,
            kind,
            Access::Traverse,
            |object| match (self.mark, expected) {
                (None, _) => verify_exact(object, &row.rule.policy(self.principals)?),
                (Some(mark), None) => verify_inherits_area(object, mark),
                (Some(_), Some(expected)) => {
                    let found = observed(object)?;
                    if found == expected {
                        return Ok(());
                    }
                    Err(AccessError::Mismatch {
                        expected: format!("{expected:?}"),
                        found: format!("{found:?}"),
                    })
                }
            },
        )
        .map_err(|error| access_failure(&subject(row), &error))
    }

    /// The complete rule that a row with this entry of the worker gets in the area.
    ///
    /// shortcut: the platform layer compares either a rule without the area or the rule of
    /// the area without a further entry, so the expected rule is read from a new object; an
    /// operation that compares the area's rule with further entries replaces this.
    fn rule_of_new_row(
        &self,
        kind: Kind,
        mark: &Principal,
        worker: &AccessEntry,
    ) -> Result<ObservedRule, WorkerError> {
        let name = format!(".rule-{}", self.lane);
        let subject = format!("expected rule {name}");
        let name = OsStr::new(&name);
        // An interrupted check leaves an empty object of either kind.
        for left in [Kind::File, Kind::Directory] {
            match self.home.remove(name, left) {
                Ok(()) | Err(DirError::NotFound | DirError::KindMismatch) => {}
                Err(error) => return Err(dir_failure(&subject, &error)),
            }
        }
        if !create_in_area(&self.home, name, kind, mark, Some(worker), &subject)? {
            return Err(dir_failure(&subject, &DirError::AlreadyExists));
        }
        let rule = on_object(
            &self.home,
            Path::new(name),
            kind,
            Access::Traverse,
            observed,
        )
        .map_err(|error| access_failure(&subject, &error))?;
        self.home
            .remove(name, kind)
            .map_err(|error| dir_failure(&subject, &error))?;
        Ok(rule)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessError, AccessPolicy, Reach, Rights, apply, grant, revoke,
        revoke_principal, verify_exact, verify_inherits_area,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    use super::{
        LaunchEnv, LayoutRow, LoopPrincipals, Node, Placement, Principals, Rule, Stage,
        create_rows, ensure_run_tree, install, layout_plan, read_charter, sign_in_refusal,
        verify_prepared,
    };
    use crate::error::WorkerError;
    use crate::table::{claim_slot, read_rows};
    use crate::windows::store::tests::{
        Fixture, deviations, group, junction, private_dir, stand_in_area, stranger,
    };
    use crate::windows::store::{lowest_free_slot, on_object, run_name};

    /// Identities of one run. The workers' shared identity stands in for the loop's, which
    /// needs an entry service.
    fn principals() -> Principals {
        let derived = |role| Principal::for_role("alpha", role).expect("derived identity");
        Principals {
            common: LoopPrincipals {
                owner: Principal::current().expect("own identity"),
                loop_members: derived(Role::Workers),
            },
            worker: derived(Role::Run("rw1.7")),
        }
    }

    fn placement(home: &Path) -> Placement {
        Placement {
            home: home.to_owned().into(),
            loop_name: String::from("alpha"),
            lane: String::from("rw1"),
            slot: 3,
        }
    }

    fn prepare() -> Stage {
        Stage::Prepare {
            brief: String::from("read back\n"),
        }
    }

    fn launch() -> Stage {
        Stage::Launch {
            estate: PathBuf::from(r"D:\estate"),
            charter: String::from("charter text\n"),
            claude_hook: PathBuf::from(r"D:\tools\superloop-claude-hook.exe"),
            record: LaunchEnv {
                driver: String::from("claude"),
                model: String::from("model-a"),
                effort: String::from("high"),
                budget: 60,
                started: String::from("2023-11-14T22:13:20Z"),
            },
        }
    }

    fn refused(outcome: Result<(), WorkerError>, status: u8, text: &str) {
        let failure = outcome.expect_err(text);
        assert!(failure.message().contains(text), "{failure}");
        assert_eq!(failure.status(), status, "{failure}");
    }

    fn is_empty(directory: &Path) -> bool {
        fs::read_dir(directory).expect("listing").next().is_none()
    }

    /// Compare the complete rule of a created row, and state who holds what in it.
    fn assert_rule(home: &Dir, row: &LayoutRow, principals: &Principals) {
        let policy = row.rule.policy(principals).expect("rule");
        let Principals { common, worker } = principals;
        let (others, reach) = match row.rule {
            Rule::LoopPasses => (
                vec![(&common.loop_members, Rights::Traverse)],
                Reach::Object,
            ),
            Rule::LoopReads => (vec![(&common.loop_members, Rights::Read)], Reach::Object),
            Rule::WorkerReads => (
                vec![(&common.loop_members, Rights::Read), (worker, Rights::Read)],
                Reach::Object,
            ),
            Rule::WorkerOwns => (vec![(worker, Rights::Modify)], Reach::Subtree),
            Rule::WorkerReports => (
                vec![
                    (&common.loop_members, Rights::Read),
                    (worker, Rights::Modify),
                ],
                Reach::Subtree,
            ),
        };
        let expected = std::iter::once((&common.owner, Rights::Full))
            .chain(others)
            .map(|(principal, rights)| AccessEntry {
                principal: principal.clone(),
                rights,
                reach,
            })
            .collect::<Vec<_>>();
        assert_eq!(policy.entries(), expected, "{row:?}");
        if row.node == Node::Directory {
            let directory = home.open_dir(&row.path, Access::Traverse);
            verify_exact(directory.expect("directory row").as_handle(), &policy)
        } else {
            let file = home.open_file(&row.path, Access::Read);
            verify_exact(file.expect("file row").as_handle(), &policy)
        }
        .expect("exact rule");
    }

    /// Each row of both stages exists with its content and exactly its rule.
    ///
    /// ´claim:runworker:every-windows-layout-row-carries-its-content-and-exact-access-rule´
    /// ´test:unit:windows-every-layout-row-carries-its-exact-rule´
    #[test]
    fn windows_every_layout_row_carries_its_exact_rule() {
        let fixture = Fixture::new("rows");
        let (placement, principals) = (placement(&fixture.home), principals());
        install(&placement, &principals, &prepare()).expect("prepared tree");
        create_rows(&placement, &principals, &launch()).expect("launch rows");
        let home = Dir::open_root(&fixture.home).expect("held home");
        let rows = [prepare(), launch()]
            .iter()
            .flat_map(|stage| layout_plan(&placement, stage).expect("plan"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 24);
        for row in &rows {
            assert_rule(&home, row, &principals);
            if let Node::File(bytes) = &row.node {
                let found = fs::read_to_string(fixture.home.join(&row.path)).expect("content");
                assert_eq!(&found, bytes, "{row:?}");
            }
        }
        verify_prepared(&placement, &principals).expect("unchanged tree");
    }

    /// The identities of one run and its lane in a folder that stands in for an area.
    fn in_area(fixture: &Fixture) -> (Placement, Principals) {
        let mut principals = principals();
        principals.common.loop_members = group(fixture);
        let mut placement = placement(&fixture.home);
        placement.home = stand_in_area(&fixture.home, &principals.common.loop_members);
        (placement, principals)
    }

    /// In an area each row of both stages carries what the area passes on and, by its rule,
    /// one entry of the worker. A withdrawal of that entry leaves the rule of the area.
    ///
    /// ´claim:runworker:every-windows-layout-row-in-an-area-adds-at-most-one-worker-entry-to-the-rule-of-the-area´
    /// ´test:unit:windows-every-layout-row-in-an-area-adds-the-worker-alone´
    #[test]
    fn windows_every_layout_row_in_an_area_adds_the_worker_alone() {
        let fixture = Fixture::new("area-rows");
        let (placement, principals) = in_area(&fixture);
        install(&placement, &principals, &prepare()).expect("prepared tree");
        create_rows(&placement, &principals, &launch()).expect("launch rows");
        verify_prepared(&placement, &principals).expect("unchanged tree");
        assert!(!fixture.home.join(".rule-rw1").exists());

        let mark = &principals.common.loop_members;
        let rows = [prepare(), launch()]
            .iter()
            .flat_map(|stage| layout_plan(&placement, stage).expect("plan"))
            .collect::<Vec<_>>();
        let mut named = rows
            .iter()
            .filter(|row| !row.rule.shared())
            .map(|row| row.path.components().collect::<PathBuf>())
            .collect::<Vec<_>>();
        named.sort();
        assert_eq!(deviations(&fixture.home, mark), named);

        let home = Dir::open_root(&fixture.home).expect("held home");
        for row in &rows {
            let entry = match row.rule {
                Rule::LoopPasses | Rule::LoopReads => None,
                Rule::WorkerReads => Some((Rights::Read, Reach::Object)),
                Rule::WorkerOwns | Rule::WorkerReports => Some((Rights::Modify, Reach::Subtree)),
            };
            on_object(
                &home,
                &row.path,
                row.node.kind(),
                Access::Manage,
                |object| {
                    if let Some((rights, reach)) = entry {
                        let entry = AccessEntry {
                            principal: principals.worker.clone(),
                            rights,
                            reach,
                        };
                        let present = grant(object, entry);
                        assert!(matches!(present, Err(AccessError::EntryPresent)), "{row:?}");
                        assert_eq!(revoke_principal(object, &principals.worker)?, 1, "{row:?}");
                    }
                    verify_inherits_area(object, mark)
                },
            )
            .expect("rule of the area");
            if let Node::File(bytes) = &row.node {
                let found = fs::read_to_string(fixture.home.join(&row.path)).expect("content");
                assert_eq!(&found, bytes, "{row:?}");
            }
        }
    }

    /// In an area the account, a further reader, a lost and a wider entry of the worker are
    /// each refused, and so is the rule that is right outside of an area.
    ///
    /// ´claim:runworker:a-prepared-windows-tree-in-an-area-refuses-every-other-entry-than-that-of-its-worker´
    /// ´test:unit:windows-prepared-tree-in-an-area-refuses-changed-rules´
    #[test]
    fn windows_prepared_tree_in_an_area_refuses_changed_rules() {
        let fixture = Fixture::new("area-changed");
        let (placement, principals) = in_area(&fixture);
        install(&placement, &principals, &prepare()).expect("prepared tree");
        let home = Dir::open_root(&fixture.home).expect("held home");
        let refuses = || {
            refused(
                verify_prepared(&placement, &principals),
                4,
                "access-policy-mismatch",
            );
        };
        let entry = |principal: &Principal, rights, reach| AccessEntry {
            principal: principal.clone(),
            rights,
            reach,
        };
        let me = &principals.common.owner;
        for (path, right) in [
            ("runs", None),
            ("worker-homes", None),
            ("worker-homes/rw1", Some((Rights::Read, Reach::Object))),
            (
                "worker-homes/rw1/clone",
                Some((Rights::Modify, Reach::Subtree)),
            ),
            (
                "worker-homes/rw1/home/.cache/tmp",
                Some((Rights::Modify, Reach::Subtree)),
            ),
        ] {
            let row = home
                .open_dir(Path::new(path), Access::Manage)
                .expect("managed row");
            for further in [
                entry(me, Rights::Full, Reach::Object),
                stranger(Rights::Read),
            ] {
                let mark = grant(row.as_handle(), further).expect("further entry");
                refuses();
                revoke(row.as_handle(), &mark).expect("withdrawal");
            }
            if let Some((rights, reach)) = right {
                let worker = &principals.worker;
                revoke_principal(row.as_handle(), worker).expect("lost entry");
                refuses();
                let wider = entry(worker, Rights::Full, reach);
                let wider = grant(row.as_handle(), wider).expect("wider entry");
                refuses();
                revoke(row.as_handle(), &wider).expect("withdrawal");
                let _standing = grant(row.as_handle(), entry(worker, rights, reach));
            }
            verify_prepared(&placement, &principals).expect("restored tree");
        }
        // An interrupted check left its object, which the next one replaces.
        fs::create_dir(fixture.home.join(".rule-rw1")).expect("left object");
        verify_prepared(&placement, &principals).expect("unchanged tree");
        assert!(!fixture.home.join(".rule-rw1").exists());

        let brief = home
            .open_file(Path::new("worker-homes/rw1/brief.md"), Access::Manage)
            .expect("managed brief");
        let outside = Rule::WorkerReads.policy(&principals).expect("rule");
        apply(brief.as_handle(), &outside).expect("rule of another place");
        refuses();
    }

    /// Two lanes share two rows of an area. Those of another rule, and a lane tree that is
    /// there, are refused.
    ///
    /// ´claim:runworker:a-windows-lane-in-an-area-takes-over-only-shared-rows-with-the-rule-of-the-area´
    /// ´test:unit:windows-worker-tree-in-an-area-takes-over-shared-rows-only´
    #[test]
    fn windows_worker_tree_in_an_area_takes_over_shared_rows_only() {
        let fixture = Fixture::new("area-shared");
        let (first, principals) = in_area(&fixture);
        let mut second = first.clone();
        second.lane = String::from("rw2");
        let ensure = || ensure_run_tree(&first.home, &principals.common).map(drop);
        ensure().expect("new run tree");
        ensure().expect("present run tree");
        install(&first, &principals, &prepare()).expect("first lane");
        install(&second, &principals, &prepare()).expect("second lane");
        refused(
            install(&first, &principals, &prepare()),
            4,
            "already has this name",
        );
        // The rule of a run tree outside of an area gives the account every right.
        let runs = fixture.home.join("runs");
        fs::remove_dir(&runs).expect("removal");
        private_dir(&runs);
        refused(ensure(), 4, "access-policy-mismatch");
        second.lane = String::from("rw3");
        refused(
            install(&second, &principals, &prepare()),
            4,
            "access-policy-mismatch",
        );
    }

    /// The worker writes its own leaves only, and reads what describes and judges it.
    ///
    /// ´claim:runworker:the-windows-layout-plan-makes-only-the-leaves-of-the-worker-writable´
    /// ´test:unit:windows-worker-writes-only-its-own-leaves´
    #[test]
    fn windows_worker_writes_only_its_own_leaves() {
        let placement = placement(Path::new(r"D:\loops\alpha"));
        let mut writable = Vec::new();
        for stage in [prepare(), launch()] {
            for row in layout_plan(&placement, &stage).expect("plan") {
                if matches!(row.rule, Rule::WorkerOwns | Rule::WorkerReports) {
                    assert_eq!(row.node, Node::Directory);
                    // The loop reads the run directory and no other leaf of the worker.
                    assert_eq!(
                        row.rule == Rule::WorkerReports,
                        row.path == Path::new("runs/3")
                    );
                    writable.push(row.path);
                } else if row.node != Node::Directory {
                    assert_eq!(row.rule, Rule::WorkerReads, "{row:?}");
                }
            }
        }
        let home = Path::new("worker-homes/rw1/home");
        let mut expected = vec![PathBuf::from("worker-homes/rw1/clone")];
        expected.extend(super::HARNESS_CHILDREN.iter().map(|child| home.join(child)));
        expected.push(PathBuf::from("runs/3"));
        assert_eq!(writable, expected);
    }

    /// ´claim:runworker:windows-launch-rows-name-the-slot-and-the-hook-and-carry-no-sign-in´
    /// ´test:unit:windows-launch-rows-name-the-slot-and-no-account´
    #[test]
    fn windows_launch_rows_name_the_slot_and_no_account() {
        let placement = placement(Path::new(r"D:\loops\alpha"));
        let rows = layout_plan(&placement, &launch()).expect("plan");
        let content = |name: &str| {
            rows.iter()
                .find(|row| row.path.ends_with(name))
                .and_then(|row| match &row.node {
                    Node::File(bytes) => Some(bytes.as_str()),
                    Node::Directory => None,
                })
                .expect("file row")
        };
        assert_eq!(
            content("identity.env").replace('/', r"\"),
            "LANE=rw1\nLOOP=alpha\nWORKER_SLOT=3\nROLE=worker\nRUN_DIR=D:\\loops\\alpha\\runs\\3\nRUBRIC=D:\\loops\\alpha\\shared\\permissions\\domain.md\nESTATE=D:\\estate\n"
        );
        assert_eq!(
            content("launch.env"),
            "DRIVER=claude\nMODEL=model-a\nEFFORT=high\nBUDGET=60\nSTARTED=2023-11-14T22:13:20Z\n"
        );
        assert_eq!(content("CLAUDE.md"), "charter text\n");
        let settings: serde_json::Value =
            serde_json::from_str(content("settings.json")).expect("settings");
        assert_eq!(
            settings
                .pointer("/hooks/PreToolUse/0/hooks/0/command")
                .and_then(serde_json::Value::as_str),
            Some("D:/tools/superloop-claude-hook.exe pre-tool-use")
        );
        assert!(!rows.iter().any(|row| row.path.ends_with("logins")));
    }

    /// A path that some shell would split, expand or resolve elsewhere never becomes a hook.
    ///
    /// ´claim:runworker:a-windows-hook-path-that-a-shell-can-misread-is-refused´
    /// ´test:unit:windows-settings-refuse-an-ambiguous-adapter-path´
    #[test]
    fn windows_settings_refuse_an_ambiguous_adapter_path() {
        for hook in [
            r"D:\my tools\hook.exe",
            r"D:\tools\$name\hook.exe",
            r"D:\tools&more\hook.exe",
            r"D:\it's\hook.exe",
            r"tools\hook.exe",
            r"\tools\hook.exe",
        ] {
            let failure = super::settings_json(Path::new(hook)).expect_err(hook);
            assert_eq!(failure.status(), 2);
            assert!(
                failure
                    .message()
                    .starts_with("host-unsupported: worker-run launch requires "),
                "{failure}"
            );
        }
    }

    /// ´claim:runworker:a-windows-launch-installs-nothing-without-a-sign-in-projection´
    /// ´test:unit:windows-launch-refuses-without-a-sign-in-projection´
    #[test]
    fn windows_launch_refuses_without_a_sign_in_projection() {
        let fixture = Fixture::new("sign-in");
        let outcome = install(&placement(&fixture.home), &principals(), &launch());
        assert_eq!(outcome, Err(sign_in_refusal()));
        assert_eq!(sign_in_refusal().status(), 2);
        assert!(is_empty(&fixture.home));
    }

    /// ´claim:runworker:a-windows-worker-tree-is-never-created-through-a-link-or-under-a-device-name´
    /// ´test:unit:windows-worker-tree-refuses-junctions-and-device-lanes´
    #[test]
    fn windows_worker_tree_refuses_junctions_and_device_lanes() {
        let fixture = Fixture::new("links");
        let elsewhere = fixture.beside("elsewhere");
        let (mut placement, principals) = (placement(&fixture.home), principals());
        placement.lane = String::from("nul");
        refused(
            install(&placement, &principals, &prepare()),
            2,
            "reserved for a device",
        );
        assert!(is_empty(&fixture.home));
        placement.lane = String::from("rw1");

        let homes = fixture.home.join("worker-homes");
        junction(&homes, &elsewhere);
        refused(install(&placement, &principals, &prepare()), 4, "is a link");
        assert!(is_empty(&elsewhere));
        fs::remove_dir(&homes).expect("link removal");

        let mut other = placement.clone();
        other.lane = String::from("rw2");
        install(&other, &principals, &prepare()).expect("neighbour lane");
        junction(&homes.join("rw1"), &elsewhere);
        refused(
            install(&placement, &principals, &prepare()),
            4,
            "already has this name",
        );
        refused(verify_prepared(&placement, &principals), 4, "is a link");
        assert!(is_empty(&elsewhere));
    }

    /// Two lanes share two rows, and what an earlier run left is not taken over.
    ///
    /// ´claim:runworker:a-windows-lane-takes-over-only-shared-rows-with-their-exact-rule´
    /// ´test:unit:windows-worker-tree-takes-over-shared-rows-only´
    #[test]
    fn windows_worker_tree_takes_over_shared_rows_only() {
        let fixture = Fixture::new("shared");
        let (first, principals) = (placement(&fixture.home), principals());
        let mut second = first.clone();
        second.lane = String::from("rw2");
        install(&first, &principals, &prepare()).expect("first lane");
        install(&second, &principals, &prepare()).expect("second lane");
        refused(
            install(&first, &principals, &prepare()),
            4,
            "already has this name",
        );
        create_rows(&first, &principals, &launch()).expect("first launch");
        // The second lane carries the same slot, as after a close that kept the directory.
        refused(
            create_rows(&second, &principals, &launch()),
            4,
            "already has this name",
        );

        let home = Dir::open_root(&fixture.home).expect("held home");
        let homes = home
            .open_dir(Path::new("worker-homes"), Access::Manage)
            .expect("managed row");
        apply(
            homes.as_handle(),
            &AccessPolicy::owner_only(principals.common.owner.clone()),
        )
        .expect("another rule");
        second.lane = String::from("rw3");
        refused(
            install(&second, &principals, &prepare()),
            4,
            "access-policy-mismatch",
        );
        assert!(!second.lane_dir().exists());
    }

    /// ´claim:runworker:a-prepared-windows-tree-refuses-a-changed-brief-rule-and-a-foreign-writer´
    /// ´test:unit:windows-prepared-tree-refuses-changed-rules´
    #[test]
    fn windows_prepared_tree_refuses_changed_rules() {
        let fixture = Fixture::new("changed");
        let (placement, principals) = (placement(&fixture.home), principals());
        install(&placement, &principals, &prepare()).expect("prepared tree");
        let home = Dir::open_root(&fixture.home).expect("held home");

        let brief = home
            .open_file(Path::new("worker-homes/rw1/brief.md"), Access::Manage)
            .expect("managed brief");
        let mark = grant(brief.as_handle(), stranger(Rights::Read)).expect("foreign reader");
        refused(
            verify_prepared(&placement, &principals),
            4,
            "access-policy-mismatch",
        );
        revoke(brief.as_handle(), &mark).expect("withdrawal");
        verify_prepared(&placement, &principals).expect("restored tree");

        let clone = home
            .open_dir(Path::new("worker-homes/rw1/clone"), Access::Manage)
            .expect("managed clone");
        let mark = grant(clone.as_handle(), stranger(Rights::Modify)).expect("foreign writer");
        refused(
            verify_prepared(&placement, &principals),
            4,
            "access-policy-mismatch",
        );
        revoke(clone.as_handle(), &mark).expect("withdrawal");

        let place = Dir::open_root(fixture.home.parent().expect("parent")).expect("held parent");
        let managed = place
            .open_dir(Path::new("home"), Access::Manage)
            .expect("managed home");
        let _mark = grant(managed.as_handle(), stranger(Rights::Modify)).expect("foreign writer");
        refused(
            verify_prepared(&placement, &principals),
            4,
            "untrusted-replacer",
        );
    }

    /// The check before a start compares the complete rule of a row that the worker writes too.
    ///
    /// ´claim:runworker:the-prepared-windows-tree-check-refuses-lost-entries-and-readers-of-writable-rows´
    /// ´test:unit:windows-prepared-tree-refuses-lost-entries-of-writable-rows´
    #[test]
    fn windows_prepared_tree_refuses_lost_entries_of_writable_rows() {
        let fixture = Fixture::new("lost-entries");
        let (placement, principals) = (placement(&fixture.home), principals());
        install(&placement, &principals, &prepare()).expect("prepared tree");
        let home = Dir::open_root(&fixture.home).expect("held home");
        let clone = home
            .open_dir(Path::new("worker-homes/rw1/clone"), Access::Manage)
            .expect("managed clone");
        let refuses = || {
            refused(
                verify_prepared(&placement, &principals),
                4,
                "access-policy-mismatch",
            );
        };
        let closed = AccessPolicy::owner_only(principals.common.owner.clone()).for_subtree();
        apply(clone.as_handle(), &closed).expect("rule without the worker");
        refuses();
        let complete = Rule::WorkerOwns.policy(&principals).expect("rule");
        apply(clone.as_handle(), &complete).expect("complete rule");
        verify_prepared(&placement, &principals).expect("restored tree");
        let _mark = grant(clone.as_handle(), stranger(Rights::Read)).expect("foreign reader");
        refuses();
    }

    /// The run tree, the claim, the run name and the rows follow each other in a new home.
    ///
    /// ´claim:runworker:a-first-windows-lane-is-claimed-and-built-from-an-empty-home´
    /// ´test:unit:windows-first-lane-runs-from-an-empty-home-to-its-tree´
    #[test]
    fn windows_first_lane_runs_from_an_empty_home_to_its_tree() {
        let fixture = Fixture::new("first-lane");
        let common = principals().common;
        let table = ensure_run_tree(&fixture.home.clone().into(), &common).expect("new run tree");
        let claimed =
            claim_slot(&table, "rw1", |taken| lowest_free_slot(2, taken)).expect("first claim");
        let run = run_name("alpha", "rw1", &claimed.claimed).expect("run name");
        let principals = Principals {
            worker: Principal::for_role("alpha", Role::Run(&run)).expect("worker identity"),
            common,
        };
        let mut placement = placement(&fixture.home);
        placement.slot = claimed.uid;
        assert_eq!(placement.table(), table);
        install(&placement, &principals, &prepare()).expect("prepared tree");
        create_rows(&placement, &principals, &launch()).expect("launch rows");
        verify_prepared(&placement, &principals).expect("unchanged tree");
        assert_eq!(read_rows(&table), Ok(vec![claimed]));
        assert_eq!(
            ensure_run_tree(&fixture.home.clone().into(), &principals.common),
            Ok(table)
        );
    }

    /// ´claim:runworker:a-windows-run-tree-that-is-a-link-or-has-another-rule-is-refused´
    /// ´test:unit:windows-run-tree-refuses-a-link-and-a-foreign-rule´
    #[test]
    fn windows_run_tree_refuses_a_link_and_a_foreign_rule() {
        let fixture = Fixture::new("run-tree");
        let elsewhere = fixture.beside("elsewhere");
        let common = principals().common;
        let ensure = || ensure_run_tree(&fixture.home.clone().into(), &common).map(|_table| ());
        let runs = fixture.home.join("runs");
        junction(&runs, &elsewhere);
        refused(ensure(), 4, "is a link");
        assert!(is_empty(&elsewhere));
        fs::remove_dir(&runs).expect("link removal");
        fs::create_dir(&runs).expect("run tree under the default rule");
        refused(ensure(), 4, "access-policy-mismatch");
    }

    /// ´claim:runworker:the-windows-charter-is-read-only-without-a-link-on-its-way´
    /// ´test:unit:windows-charter-is-read-without-links´
    #[test]
    fn windows_charter_is_read_without_links() {
        let fixture = Fixture::new("charter");
        let estate = fixture.beside("estate");
        let read = || read_charter(&estate);
        assert_eq!(read().expect_err("absent charter").status(), 4);
        let charters = estate.join("charters");
        fs::create_dir(&charters).expect("charter directory");
        fs::write(charters.join("worker.md"), "charter\n").expect("charter");
        assert_eq!(read(), Ok(String::from("charter\n")));
        let moved = fixture.beside("moved").join("charters");
        fs::rename(&charters, &moved).expect("moved directory");
        junction(&charters, &moved);
        assert!(charters.join("worker.md").is_file());
        refused(read().map(|_| ()), 4, "is a link");
    }

    /// The loop identity exists only where the platform layer derives it, and no other
    /// identity replaces it.
    ///
    /// ´claim:runworker:windows-worker-identities-take-the-issued-loop-identity-or-refuse-by-name´
    /// ´test:unit:windows-worker-identities-refuse-without-the-entry-service´
    #[test]
    fn windows_worker_identities_refuse_without_the_entry_service() {
        let run = run_name("alpha", "rw1", "1700000000000000000").expect("run name");
        match (
            Principal::for_role("alpha", Role::Loop),
            Principals::derive("alpha", &run),
        ) {
            (Ok(issued), Ok(derived)) => assert_eq!(derived.common.loop_members, issued),
            (Err(_), Err(failure)) => {
                assert_eq!(failure.status(), 2);
                assert_eq!(
                    failure.message(),
                    "identity-strength-insufficient: worker tree of loop alpha requires the loop identity of the entry service"
                );
            }
            outcome => panic!("the identities disagree: {outcome:?}"),
        }
        let failure = Principals::derive("alpha", &"a".repeat(60)).expect_err("long run name");
        assert!(
            failure.message().starts_with("name-not-representable: "),
            "{failure}"
        );
    }
}
