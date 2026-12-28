//! Publication into the owner-held, loop-group-readable policy tier.
//!
//! On Windows the loop's identity stands where Unix has the loop's group. Only the
//! entry service issues it. Without that service no process of the loop differs from the
//! owner, so the publication refuses by name, and the withdrawal still works.

use super::*;
use execute_command::snapshot::{PolicySnapshot, Source};
#[cfg(unix)]
use nix::sys::stat::fchmod;
#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::Read as _;

#[cfg(windows)]
use loop_home::registry::Boundary;
#[cfg(windows)]
use superloop_cli_common::platform::access::{verify_exact, verify_only_trusted_can_replace};
#[cfg(windows)]
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role};

#[cfg(windows)]
use crate::host_refusal::{detail, refused};

/// The publication's name in refusals.
#[cfg(windows)]
const PUBLICATION: &str = "direct policy publication";

#[cfg(windows)]
fn custody(error: &(dyn std::error::Error + 'static)) -> LaneError {
    problem("execute-command-snapshot-custody", detail(error))
}

#[cfg(unix)]
fn observed_tier_identity(root: &OwnedFd, owner: u32) -> Result<(u32, u32), LaneError> {
    let refusal = |detail: String| problem("execute-command-snapshot-custody", detail);
    let mut identity = None;
    for name in ["shared", "private", "direct"] {
        let fd = nix::fcntl::openat2(
            root,
            name,
            nix::fcntl::OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
                .resolve(
                    nix::fcntl::ResolveFlag::RESOLVE_NO_SYMLINKS
                        | nix::fcntl::ResolveFlag::RESOLVE_BENEATH,
                ),
        )
        .map_err(|error| refusal(error.to_string()))?;
        let stat = fstat(&fd).map_err(|error| refusal(error.to_string()))?;
        let current = (stat.st_uid, stat.st_gid);
        if stat.st_uid == owner
            || stat.st_mode & 0o022 != 0
            || identity.is_some_and(|expected| expected != current)
            || name != "shared"
                && stat.st_mode & 0o7777 != loop_home::mail::acl::preserved_mode(&fd, 0o700)
        {
            return Err(refusal(
                "shared, private and direct must have the same independent loop owner and group"
                    .into(),
            ));
        }
        identity = Some(current);
    }
    identity.ok_or_else(|| refusal("loop identity tiers are absent".into()))
}

impl Store {
    pub(crate) fn report_snapshot_failure(error: &LaneError) -> Value {
        let report = json!({"published":false,"rule":error.kind,"detail":error.detail});
        let _diagnostic = writeln!(
            std::io::stderr().lock(),
            "direct-policy-publication {report}"
        );
        report
    }
    /// Hold the policy tier: the owner's, written by nobody else. A publication also
    /// requires the group of the observed loop and mode 02750.
    #[cfg(unix)]
    fn policy_directory(
        &self,
        required: bool,
        publishing: bool,
    ) -> Result<Option<OwnedFd>, LaneError> {
        if !required
            && std::fs::symlink_metadata(&self.loop_root)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(None);
        }
        let root = crate::home::pin_parent(&self.loop_root, self.owner)?;
        let directory = match open_child(&root, "policy", OFlag::O_RDONLY | OFlag::O_DIRECTORY, 0) {
            Ok(fd) => fd,
            Err(error) => {
                // Before ensure installs the new tier, no direct reader can act.
                if !required
                    && matches!(
                        nix::sys::stat::fstatat(
                            &root,
                            "policy",
                            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW
                        ),
                        Err(Errno::ENOENT)
                    )
                {
                    return Ok(None);
                }
                return Err(problem("execute-command-snapshot-custody", error.detail));
            }
        };
        let stat = fstat(&directory)
            .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))?;
        if stat.st_uid != self.owner || stat.st_mode & 0o022 != 0 {
            return Err(problem(
                "execute-command-snapshot-custody",
                "policy directory is not held exclusively by the owner",
            ));
        }
        if publishing
            && (stat.st_gid != self.observed_loop_identity(&root)?.1
                || stat.st_mode & 0o7777 != 0o2750)
        {
            return Err(problem(
                "execute-command-snapshot-custody",
                "run loop-home ensure for the owner-held loop-group policy tier",
            ));
        }
        Ok(Some(directory))
    }

    /// Hold the policy tier: the owner's, replaced by nobody but the owner, the host and
    /// its administrators. A publication also requires the rule of [`Self::policy_rule`].
    #[cfg(windows)]
    fn policy_directory(
        &self,
        required: bool,
        publishing: bool,
    ) -> Result<Option<HeldDir>, LaneError> {
        if !required
            && std::fs::symlink_metadata(&self.loop_root)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(None);
        }
        let root = pin_root(&self.loop_root, self.owner())?;
        let directory = match root.open_dir(Path::new("policy"), dir::Access::Write) {
            // Before ensure installs the new tier, no direct reader can act.
            Err(dir::DirError::NotFound) if !required => return Ok(None),
            opened => opened.map_err(|error| custody(&error))?,
        };
        let trusted =
            crate::pinned::trusted_with(self.owner().clone()).map_err(|error| custody(&error))?;
        verify_only_trusted_can_replace(directory.as_handle(), &trusted)
            .map_err(|error| custody(&error))?;
        if Principal::owner_of(directory.as_handle()).map_err(|error| custody(&error))?
            != *self.owner()
        {
            return Err(problem(
                "execute-command-snapshot-custody",
                "policy directory is not held exclusively by the owner",
            ));
        }
        if publishing {
            verify_tier(&directory, &self.policy_rule()?)?;
        }
        Ok(Some(directory))
    }

    /// The identity that the loop's own processes hold.
    ///
    /// # Errors
    /// Refuses with `identity-strength-insufficient` for a loop with another boundary than
    /// `entry-service` and where no entry service issues that identity, because a rule for
    /// the loop alone could then name nobody. A name that gives no identity refuses as
    /// `name-not-representable`. The form of the acting process does not matter: the
    /// publisher is the owner outside the loop.
    #[cfg(windows)]
    fn loop_identity(&self) -> Result<Principal, LaneError> {
        let requires = |property: &str| {
            problem(
                "identity-strength-insufficient",
                format!("{PUBLICATION} requires {property}"),
            )
        };
        let absent = || requires("the loop identity of the entry service");
        if self.boundary != Boundary::EntryService {
            return Err(requires(&format!(
                "the entry service; loop {} declares {}",
                self.loop_name,
                self.boundary.as_str()
            )));
        }
        (self.service)(PUBLICATION).map_err(|reason| {
            // The refusal keeps one text for every cause, so the cause goes to the diagnostics.
            Self::report_snapshot_failure(&requires(&format!("the entry service: {reason}")));
            absent()
        })?;
        Principal::for_role(&self.loop_name, Role::Loop).map_err(|error| match error {
            IdentityError::RoleUnavailable(_) => absent(),
            IdentityError::RoleName => crate::credential::misnamed(PUBLICATION, &self.loop_name),
            error => custody(&error),
        })
    }

    /// The rule of the tier and its snapshot: the owner's, read by the loop alone.
    #[cfg(windows)]
    fn policy_rule(&self) -> Result<AccessPolicy, LaneError> {
        Ok(AccessPolicy::owner_and_readers(
            self.owner().clone(),
            self.loop_identity()?,
        ))
    }

    /// The loop's user number, which the snapshot binds.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_wraps)] // the Windows sibling has no number to give
    const fn snapshot_uid(&self) -> Result<u32, LaneError> {
        Ok(self.loop_uid)
    }

    /// Refuse to bind the snapshot: its schema names the loop by a user number, which
    /// this host does not have.
    #[cfg(windows)]
    #[allow(clippy::unused_self)] // the Unix sibling reads the registry's number
    fn snapshot_uid(&self) -> Result<u32, LaneError> {
        Err(refused(
            PUBLICATION,
            "a policy snapshot that binds the loop without a user number",
        ))
    }

    #[cfg(unix)]
    fn observed_loop_identity(&self, root: &OwnedFd) -> Result<(u32, u32), LaneError> {
        let refusal = |detail: String| problem("execute-command-snapshot-custody", detail);
        if self.owner != nix::unistd::geteuid().as_raw() {
            return Err(refusal(
                "snapshot writer differs from the effective owner".into(),
            ));
        }
        observed_tier_identity(root, self.owner)
    }

    pub(super) fn invalidate_snapshot(&self) -> Result<(), LaneError> {
        let _phase = super::hold::phase(super::hold::Phase::Withdraw);
        if let Some(directory) = self.policy_directory(false, false)? {
            remove_snapshot(directory)?;
        }
        Ok(())
    }

    pub(super) fn withdraw_snapshot_for_write(&self) {
        if let Err(error) = self.invalidate_snapshot() {
            Self::report_snapshot_failure(&error);
        }
    }

    pub(super) fn publish_after_write(&self) -> Value {
        match self.publish_snapshot_locked(true) {
            Ok(report) => report,
            Err(error) => {
                // Also withdraw a rename that succeeded before a directory-sync failure.
                self.withdraw_snapshot_for_write();
                Self::report_snapshot_failure(&error)
            }
        }
    }

    /// Publish policy while holding the same exclusive lock as its source writers.
    ///
    /// # Errors
    /// Refuses unsafe tiers, unreadable sources or incomplete publication.
    pub fn publish_snapshot(&self) -> Result<Value, LaneError> {
        let _lock = self.write_lock("publish_snapshot")?;
        self.invalidate_snapshot()?;
        self.publish_snapshot_locked(true)
            .inspect_err(|_| self.withdraw_snapshot_for_write())
    }

    fn snapshot_rubric(&self, configuration: Option<Vec<u8>>) -> Result<Value, LaneError> {
        match configuration {
            None => Ok(json!({"path":null,"sha256":null,"text":null,"agent":null})),
            Some(bytes) => {
                let table = crate::door::config::parse(&bytes)?;
                let root = table["rubric_root"]
                    .as_str()
                    .ok_or_else(|| problem("door-rubric-unavailable", "rubric_root is absent"))?;
                let path = Path::new(root).join("permissions").join("door.md");
                let (file, readable) = self.open_rubric(&path)?;
                let mut text = String::new();
                let read = file.take(65_537).read_to_string(&mut text);
                super::hold::read_bytes(text.len());
                read.map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
                if text.len() > 65_536 || text.trim().is_empty() {
                    return Err(problem("door-rubric-unavailable", "rubric exceeds bound"));
                }
                Ok(
                    json!({"path":path,"sha256":execute_command::rubric::sha256_digest(text.as_bytes()),"text":if readable {None} else {Some(text)},"agent":table}),
                )
            }
        }
    }

    /// Open the rubric through its checked ancestors, and tell whether the loop can read
    /// it at its place.
    #[cfg(unix)]
    fn open_rubric(&self, path: &Path) -> Result<(File, bool), LaneError> {
        let root_fd = crate::home::pin_parent(&self.loop_root, self.owner)?;
        let (loop_uid, group) = self.observed_loop_identity(&root_fd)?;
        let fd = rubric_file(path, self.owner, loop_uid)?;
        let stat =
            fstat(&fd).map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
        if ![0, self.owner, loop_uid].contains(&stat.st_uid)
            || stat.st_mode & 0o022 != 0
            || SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
        {
            return Err(problem(
                "door-rubric-unavailable",
                "published rubric custody differs",
            ));
        }
        Ok((File::from(fd), loop_readable(path, loop_uid, group)))
    }

    /// Open the rubric through its checked ancestors. The platform layer does not tell
    /// what another identity can read, so the answer is no and the snapshot carries the
    /// text.
    #[cfg(windows)]
    fn open_rubric(&self, path: &Path) -> Result<(File, bool), LaneError> {
        let mut trusted = crate::pinned::trusted_with(self.owner().clone())
            .map_err(|error| problem("door-rubric-unavailable", detail(&error)))?;
        trusted.push(self.loop_identity()?);
        Ok((rubric_file(path, &trusted)?, false))
    }

    pub(super) fn publish_snapshot_locked(&self, required: bool) -> Result<Value, LaneError> {
        let _phase = super::hold::phase(super::hold::Phase::Policy);
        #[cfg(unix)]
        #[cfg(test)]
        super::publication_tests::begin_publication()?;
        let Some(directory) = self.policy_directory(required, true)? else {
            return Ok(json!({"published":false,"reason":"policy tier is not provisioned"}));
        };
        let current = self.current_snapshot_store()?;
        let source = |revision: String, value: Value| {
            Source::new(revision, value).map_err(super::super::command::shape)
        };
        let ledger = self.read_modes()?;
        let modes = ledger.value();
        let effective = current.snapshot_effective(&ledger, &modes)?;
        let configuration = read_leaf(self.state_dir(), "door.toml", self.owner(), 65_536)?;
        let door = read_leaf(
            self.state_dir(),
            "door-install-generation.json",
            self.owner(),
            65_536,
        )?
        .is_some();
        let rubric = self.snapshot_rubric(configuration)?;
        let learned = if door {
            self.read_learned()?
        } else {
            json!({"schema":1,"groups":{},"absent_door":true})
        };
        let stamp = now_nanos().to_string();
        let learned_bytes = serde_json::to_vec(&learned)
            .map_err(|error| problem("requests-learned-index", error.to_string()))?;
        let snapshot = PolicySnapshot {
            schema: 1,
            loop_name: self.loop_name.clone(),
            loop_uid: self.snapshot_uid()?,
            written_at: stamp.clone(),
            door,
            registry: source(
                current.registry_digest.clone(),
                json!({"floor":current.floor.as_str(),"root":self.loop_root}),
            )?,
            modes: source(
                modes["revision"].to_string(),
                json!({"ledger":modes,"effective":effective}),
            )?,
            learned: source(
                execute_command::rubric::sha256_digest(&learned_bytes),
                learned,
            )?,
            rubric: source(
                rubric["sha256"].as_str().unwrap_or("absent").to_owned(),
                rubric,
            )?,
        };
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|error| problem("execute-command-record-shape", error.to_string()))?;
        self.write_snapshot(directory, &bytes)?;
        Ok(
            json!({"published":true,"path":self.loop_root.join("policy").join("snapshot.json"),"sha256":execute_command::rubric::sha256_digest(&bytes),"written_at":stamp}),
        )
    }

    /// Write a sibling of mode 0640 in the tier's group and rename it over the snapshot.
    #[cfg(unix)]
    #[allow(clippy::unused_self)] // the Windows sibling names the readers itself
    fn write_snapshot(&self, directory: OwnedFd, bytes: &[u8]) -> Result<(), LaneError> {
        let temporary = format!(
            ".snapshot.{}.{}.tmp",
            std::process::id(),
            STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let fd = open_child(
            &directory,
            &temporary,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
            0o640,
        )?;
        fchmod(&fd, FileMode::from_bits_truncate(0o640))
            .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))?;
        let mut file = File::from(fd);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))?;
        nix::fcntl::renameat(&directory, temporary.as_str(), &directory, "snapshot.json")
            .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))?;
        #[cfg(test)]
        super::publication_tests::directory_sync(&directory)?;
        File::from(directory)
            .sync_all()
            .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))?;
        Ok(())
    }

    /// Write a sibling that carries the rule of the tier from its first moment and
    /// publish it over the snapshot.
    #[cfg(windows)]
    #[allow(clippy::needless_pass_by_value)] // the Unix sibling syncs and closes it
    fn write_snapshot(&self, directory: HeldDir, bytes: &[u8]) -> Result<(), LaneError> {
        replace_snapshot(&directory, bytes, &self.policy_rule()?)
    }

    fn snapshot_effective(
        &self,
        ledger: &ModeLedger,
        modes: &Value,
    ) -> Result<serde_json::Map<String, Value>, LaneError> {
        let mut effective = serde_json::Map::new();
        // All classes share one inventory, and audit-only publications need none.
        let mut runs = None;
        for class in modes["classes"].as_array().into_iter().flatten() {
            let name = class["class"]
                .as_str()
                .ok_or_else(|| problem("door-mode-record-refusal", "class absent"))?;
            if ledger.current(&ModeTarget::Loop).is_some() {
                let value = self.base_effective(ledger, name)?;
                if value["mode"] != "audit" && runs.is_none() {
                    runs = Some(self.all_runs(None)?);
                }
                effective.insert(
                    name.to_owned(),
                    Self::effective_from_runs(
                        ledger,
                        name,
                        value,
                        runs.as_deref().unwrap_or_default(),
                        self.floor,
                    )?,
                );
            }
        }
        Ok(effective)
    }

    fn current_snapshot_store(&self) -> Result<Self, LaneError> {
        let owner_home = self.loop_root.ancestors().nth(3).ok_or_else(|| {
            problem(
                "execute-command-snapshot-custody",
                "registered loop root is incomplete",
            )
        })?;
        let current = Self::open_for_snapshot(owner_home, &self.loop_name)?;
        let changed = || {
            problem(
                "execute-command-snapshot-identity",
                "registry custody changed while the store was open",
            )
        };
        #[cfg(unix)]
        if current.loop_uid != self.loop_uid {
            return Err(changed());
        }
        #[cfg(windows)]
        if current.boundary != self.boundary {
            return Err(changed());
        }
        if current.loop_root != self.loop_root
            || !same_directory(current.state_dir(), self.state_dir())
                .map_err(|error| problem("execute-command-snapshot-custody", error.detail))?
        {
            return Err(changed());
        }
        Ok(current)
    }
}

/// Remove the snapshot if there is one and sync the tier.
#[cfg(unix)]
fn remove_snapshot(directory: OwnedFd) -> Result<(), LaneError> {
    match unlinkat(&directory, "snapshot.json", UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(error) => {
            return Err(problem(
                "execute-command-snapshot-custody",
                error.to_string(),
            ));
        }
    }
    File::from(directory)
        .sync_all()
        .map_err(|error| problem("execute-command-snapshot-custody", error.to_string()))
}

/// Remove the snapshot if there is one. The name is free on return; the host offers no
/// request to write a removal through.
#[cfg(windows)]
#[allow(clippy::needless_pass_by_value)] // the Unix sibling syncs and closes it
fn remove_snapshot(directory: HeldDir) -> Result<(), LaneError> {
    match directory.remove(OsStr::new("snapshot.json"), Kind::File) {
        Err(dir::DirError::NotFound) => Ok(()),
        removed => removed.map_err(|error| custody(&error)),
    }
}

/// Require the complete rule of the policy tier, which may also pass to later children.
#[cfg(windows)]
fn verify_tier(directory: &HeldDir, rule: &AccessPolicy) -> Result<(), LaneError> {
    verify_exact(directory.as_handle(), rule)
        .or_else(|error| {
            verify_exact(directory.as_handle(), &rule.clone().for_subtree()).map_err(|_| error)
        })
        .map_err(|error| {
            problem(
                "execute-command-snapshot-custody",
                format!(
                    "run loop-home ensure for the owner-held loop-readable policy tier: {}",
                    detail(&error)
                ),
            )
        })
}

/// Publish a snapshot with the rule over an earlier one, whose open readers keep it. The
/// writer has the request lock, so the wait for a held one shares the limit of its records.
#[cfg(windows)]
fn replace_snapshot(
    directory: &HeldDir,
    bytes: &[u8],
    rule: &AccessPolicy,
) -> Result<(), LaneError> {
    let temporary = format!(
        ".snapshot.{}.{}.tmp",
        std::process::id(),
        STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let staged = OsStr::new(&temporary);
    stage(directory, staged, bytes, rule).map_err(|error| custody(&error))?;
    let target = OsStr::new("snapshot.json");
    let published = publish_record(directory, staged, target);
    if published.is_err() {
        // The publication's failure is the cause to report; the removal is cleanup.
        drop(directory.remove(staged, Kind::File));
    }
    published.map_err(|error| custody(&error))
}

/// Open the rubric without following a link. Only `trusted` can replace the file and
/// every directory above it, at the drive root also the host's installer.
#[cfg(windows)]
fn rubric_file(path: &Path, trusted: &[Principal]) -> Result<File, LaneError> {
    let refusal = |place: &Path, text: String| {
        problem(
            "door-rubric-unavailable",
            format!("{}: {text}", place.display()),
        )
    };
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal(path, "path names no file".into()));
    };
    let file = crate::pinned::hold_trusted(folder, trusted, dir::Access::Traverse)
        .map_err(|(reached, error)| refusal(&reached, detail(&error)))?
        .open_file(Path::new(name), dir::Access::Read)
        .map_err(|error| refusal(path, detail(&error)))?;
    verify_only_trusted_can_replace(file.as_handle(), trusted)
        .map_err(|error| refusal(path, detail(&error)))?;
    Ok(file)
}

#[cfg(unix)]
fn rubric_ancestor(
    uid: u32,
    mode: u32,
    owner: &loop_home::ancestor::Owners,
    loop_owner: &loop_home::ancestor::Owners,
) -> Result<(), LaneError> {
    owner
        .check(uid)
        .or_else(|_| loop_owner.check(uid))
        .map_err(|error| problem("door-rubric-unavailable", error))?;
    let sticky_root = owner.is_root(uid) && mode & 0o1777 == 0o1777;
    if mode & 0o022 != 0 && !sticky_root {
        return Err(problem(
            "door-rubric-unavailable",
            "published rubric ancestor is replaceable",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn rubric_file(path: &Path, owner: u32, loop_uid: u32) -> Result<OwnedFd, LaneError> {
    loop_home::anchor::HostVerifier::current()
        .map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
    let owners = loop_home::ancestor::Owners::current(owner)
        .map_err(|error| problem("door-rubric-unavailable", error))?;
    let loop_owners = loop_home::ancestor::Owners::current(loop_uid)
        .map_err(|error| problem("door-rubric-unavailable", error))?;

    let mut parent = nix::fcntl::open(
        "/",
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        FileMode::empty(),
    )
    .map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
    let root =
        fstat(&parent).map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
    rubric_ancestor(root.st_uid, root.st_mode, &owners, &loop_owners)?;
    let relative = path
        .strip_prefix("/")
        .map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(name) = component else {
            return Err(problem(
                "door-rubric-unavailable",
                "rubric path is not normal",
            ));
        };
        let last = components.peek().is_none();
        let fd = nix::fcntl::openat2(
            &parent,
            Path::new(name),
            nix::fcntl::OpenHow::new()
                .flags(if last {
                    OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC
                } else {
                    OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC
                })
                .resolve(
                    nix::fcntl::ResolveFlag::RESOLVE_BENEATH
                        | nix::fcntl::ResolveFlag::RESOLVE_NO_SYMLINKS,
                ),
        )
        .map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
        if last {
            return Ok(fd);
        }
        let stat =
            fstat(&fd).map_err(|error| problem("door-rubric-unavailable", error.to_string()))?;
        rubric_ancestor(stat.st_uid, stat.st_mode, &owners, &loop_owners)?;
        parent = fd;
    }
    Err(problem("door-rubric-unavailable", "rubric file is absent"))
}

#[cfg(unix)]
fn loop_readable(path: &Path, uid: u32, gid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    path.ancestors().all(|component| {
        std::fs::symlink_metadata(component).is_ok_and(|metadata| {
            let bits = if metadata.uid() == uid {
                metadata.mode() >> 6
            } else if metadata.gid() == gid {
                metadata.mode() >> 3
            } else {
                metadata.mode()
            };
            !metadata.file_type().is_symlink()
                && if component == path {
                    bits & 4 != 0
                } else {
                    metadata.is_dir() && bits & 1 != 0
                }
        })
    })
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;

    /// # Panics
    /// Panics if host ownership or the link-free rubric walk grants unrelated authority.
    /// ´claim:superlooplane:host-rubric-walk-refuses-nobody´
    /// ´test:unit:host-rubric-walk-refuses-nobody´
    #[test]
    fn host_rubric_walk_refuses_nobody() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let owner = loop_home::ancestor::Owners::current(uid).expect("host map");
        let loop_owner = loop_home::ancestor::Owners::current(uid + 1).expect("loop map");
        for mode in [0o755, 0o1777] {
            assert_eq!(
                rubric_ancestor(65534, mode, &owner, &loop_owner)
                    .expect_err("nobody is not root")
                    .kind,
                "door-rubric-unavailable"
            );
        }
        rubric_ancestor(0, 0o1777, &owner, &loop_owner).expect("sticky root");
        rubric_ancestor(uid + 1, 0o700, &owner, &loop_owner).expect("granted loop");
        let root = tempfile::tempdir().expect("root");
        let file = root.path().join("rubric");
        fs::write(&file, "rubric").expect("rubric");
        rubric_file(&file, uid, uid + 1).expect("host file");
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&file, &link).expect("link");
        assert_eq!(
            rubric_file(&link, uid, uid + 1).expect_err("link").kind,
            "door-rubric-unavailable"
        );
    }

    fn fixture() -> (super::super::tests::Fixture, Store) {
        let fixture = super::super::tests::Fixture::new();
        let store = fixture.snapshot_store();
        (fixture, store)
    }

    /// ´test:unit:observed-loop-tiers-validate-search-acl-masks´
    #[test]
    fn observed_loop_tiers_validate_search_acl_masks() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = File::open(fixture.path()).expect("root");
        let owner = nix::unistd::Uid::effective().as_raw() + 1;
        for name in ["shared", "private", "direct"] {
            let path = fixture.path().join(name);
            fs::create_dir(&path).expect("tier");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("private mode");
            loop_home::mail::acl::install(&File::open(path).expect("tier"), owner + 1, true)
                .expect("real search ACL");
        }
        let fd: OwnedFd = root.into();
        observed_tier_identity(&fd, owner).expect("search grants");
        for name in ["private", "direct"] {
            let path = fixture.path().join(name);
            // Read-only widening was accepted by the group-bit hotfix too.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).expect("widen mask");
            assert_eq!(
                observed_tier_identity(&fd, owner)
                    .expect_err("widened mask")
                    .kind,
                "execute-command-snapshot-custody"
            );
            fs::set_permissions(path, fs::Permissions::from_mode(0o710)).expect("restore mask");
        }
        observed_tier_identity(&fd, owner).expect("restored grants");
    }

    /// ´test:unit:direct-policy-writer-compares-policy-group-with-observed-loop-tiers´
    #[test]
    fn direct_policy_writer_compares_policy_group_with_observed_loop_tiers() {
        let (_fixture, store) = fixture();
        if std::env::var_os("SUPERLOOP_TEST_DIRECT_HOME").is_none() {
            assert_eq!(
                store
                    .publish_snapshot()
                    .expect_err("independent tiers required")
                    .kind,
                "execute-command-snapshot-custody"
            );
            return;
        }
        store.publish_snapshot().expect("observed loop group");
        let policy = store.loop_root.join("policy");
        let group = fs::metadata(store.loop_root.join("shared"))
            .expect("loop group")
            .gid();
        let wrong_group = nix::unistd::getegid();
        assert_ne!(wrong_group.as_raw(), group);
        nix::unistd::chown(&policy, None, Some(wrong_group)).expect("owner group twin");
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o2750)).expect("twin mode");
        assert_eq!(
            store
                .publish_snapshot()
                .expect_err("owner group is not the loop group")
                .kind,
            "execute-command-snapshot-custody"
        );
        nix::unistd::chown(&policy, None, Some(nix::unistd::Gid::from_raw(group)))
            .expect("restore loop group");
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o2750)).expect("restored mode");
        store.publish_snapshot().expect("restored observed group");
    }

    /// ´test:unit:direct-policy-publication-preserves-floor-derived-absence-and-mode-revisions´
    #[test]
    fn direct_policy_publication_preserves_floor_derived_absence_and_mode_revisions() {
        let (_fixture, store) = fixture();
        if std::env::var_os("SUPERLOOP_TEST_DIRECT_HOME").is_none() {
            assert_eq!(
                store
                    .publish_snapshot()
                    .expect_err("independent loop tiers required")
                    .kind,
                "execute-command-snapshot-custody"
            );
            return;
        }
        let published = store.publish_snapshot().expect("publish absent settings");
        let path = store.loop_root.join("policy/snapshot.json");
        let first = PolicySnapshot::decode(&fs::read(&path).expect("snapshot")).expect("shape");
        assert_eq!(first.modes.value["ledger"]["revision"], 0);
        assert_eq!(first.registry.value["floor"], "audit");
        assert!(!first.door);
        assert_eq!(first.learned.value["groups"], json!({}));
        assert_eq!(
            fs::metadata(&path).expect("metadata").mode() & 0o7777,
            0o640
        );
        assert_eq!(
            fs::metadata(&path).expect("metadata").gid(),
            fs::metadata(store.loop_root.join("shared"))
                .expect("loop group")
                .gid()
        );
        assert!(store.loop_root.join("direct").is_dir());
        store.ensure_first_mode("compute").expect("first settings");
        let second =
            PolicySnapshot::decode(&fs::read(&path).expect("updated snapshot")).expect("shape");
        assert_eq!(second.modes.value["ledger"]["revision"], 2);
        assert_ne!(first.modes.sha256, second.modes.sha256);
        assert_eq!(second.modes.value["effective"]["compute"]["mode"], "audit");
        assert_ne!(
            published["sha256"],
            execute_command::rubric::sha256_digest(&fs::read(&path).expect("bytes"))
        );
    }

    /// ´test:unit:direct-policy-publication-failure-withdraws-stale-policy´
    #[test]
    fn direct_policy_publication_failure_withdraws_stale_policy() {
        let (_fixture, store) = fixture();
        if std::env::var_os("SUPERLOOP_TEST_DIRECT_HOME").is_none() {
            assert_eq!(
                store
                    .publish_snapshot()
                    .expect_err("independent loop tiers required")
                    .kind,
                "execute-command-snapshot-custody"
            );
            return;
        }
        store.publish_snapshot().expect("initial snapshot");
        replace_leaf(
            store.state_dir(),
            "door.toml",
            b"not valid toml",
            store.owner,
            65_536,
        )
        .expect("changed source");
        assert!(store.publish_snapshot().is_err());
        assert!(!store.loop_root.join("policy/snapshot.json").exists());
    }

    /// ´test:unit:direct-policy-publication-refreshes-a-long-lived-stores-registry-floor´
    #[test]
    fn direct_policy_publication_refreshes_a_long_lived_stores_registry_floor() {
        let (fixture, store) = fixture();
        if std::env::var_os("SUPERLOOP_TEST_DIRECT_HOME").is_none() {
            assert_eq!(
                store
                    .publish_snapshot()
                    .expect_err("independent loop tiers required")
                    .kind,
                "execute-command-snapshot-custody"
            );
            return;
        }
        store.publish_snapshot().expect("initial policy");
        let path = store.loop_root.join("policy/snapshot.json");
        let first = PolicySnapshot::decode(&fs::read(&path).expect("snapshot")).expect("shape");
        let registry = fixture.home.join(".config/loops/registry.toml");
        let source = fs::read_to_string(&registry).expect("registry");
        fs::write(
            &registry,
            source.replace(
                "name = \"alpha\"",
                "name = \"alpha\", door_floor = \"enforce\"",
            ),
        )
        .expect("owner changes floor");
        store
            .publish_snapshot()
            .expect("long-lived store republishes");
        let next = PolicySnapshot::decode(&fs::read(&path).expect("snapshot")).expect("shape");
        assert_eq!(next.registry.value["floor"], "enforce");
        assert_ne!(first.registry.revision, next.registry.revision);
    }
}

#[cfg(windows)]
#[cfg(test)]
mod windows_tests {
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use loop_home::registry::Boundary;
    use serde_json::{Value, json};
    use superloop_cli_common::platform::access::{AccessPolicy, verify_exact};
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};
    use superloop_cli_common::platform::unit::{Stream, Wait, spawn};

    use super::super::windows_tests::Fixture;
    use super::super::{MODES_FILE, Store};
    use super::{AsHeld as _, replace_snapshot, rubric_file, verify_tier};
    use crate::credential::answers;
    use crate::held::{holds, within_hold_limit};
    use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private, shared};
    use crate::pinned::trusted_with;
    use crate::program_start::inherited_record;

    /// Provision the loop's home with a policy tier of the given rule.
    fn tier(fixture: &Fixture, rule: &AccessPolicy) -> PathBuf {
        let home = folder(fixture.root.path(), "home", &private());
        folder(&home, "policy", rule)
    }

    /// Without the tier there is no reader, so nothing is refused.
    ///
    /// ´test:unit:windows-snapshot-requires-a-loop-identity´
    #[test]
    fn windows_snapshot_requires_a_loop_identity() {
        let fixture = Fixture::new();
        let store = &fixture.store;
        let absent = json!({"published":false,"reason":"policy tier is not provisioned"});
        let report = store.publish_snapshot_locked(false).expect("absent home");
        assert_eq!(report, absent);
        let home = folder(fixture.root.path(), "home", &private());
        let report = store.publish_snapshot_locked(false).expect("absent tier");
        assert_eq!(report, absent);
        let error = store.publish_snapshot().expect_err("required tier");
        assert_eq!(error.kind, "execute-command-snapshot-custody");

        let policy = folder(&home, "policy", &private());
        for error in [
            store.publish_snapshot_locked(false).expect_err("tier"),
            store.publish_snapshot().expect_err("required tier"),
        ] {
            assert_eq!(
                (error.status, error.kind),
                (2, "identity-strength-insufficient")
            );
            assert_eq!(
                error.detail,
                "direct policy publication requires the loop identity of the entry service"
            );
        }
        assert!(!policy.join("snapshot.json").exists());
    }

    /// The refusal has one text for every cause. A child shows its diagnostics, because
    /// the stream of the test process is shared.
    ///
    /// ´test:unit:windows-snapshot-diagnostics-name-why-the-service-is-absent´
    #[test]
    fn windows_snapshot_diagnostics_name_why_the_service_is_absent() {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        let arguments = [
            format!("{module}::windows_snapshot_requires_a_loop_identity").into(),
            "--exact".into(),
        ];
        let program = std::env::current_exe().expect("test program");
        let mut start = inherited_record(&program, arguments.into(), false).expect("start record");
        start.stdin = Stream::Null;
        start.stdout = Stream::Null;
        start.stderr = Stream::Pipe;
        let mut unit = spawn(start).expect("child");
        let mut diagnostics = String::new();
        unit.stderr
            .take()
            .expect("diagnostics")
            .read_to_string(&mut diagnostics)
            .expect("diagnostics");
        let end = unit.wait(Some(Duration::from_secs(60))).expect("wait");
        assert_eq!(end, Wait::Exited(0), "{diagnostics}");
        let reports: Vec<Value> = diagnostics
            .lines()
            .filter_map(|line| line.strip_prefix("direct-policy-publication "))
            .map(|report| serde_json::from_str(report).expect("report"))
            .collect();
        let expected = json!({
            "published":false,
            "rule":"identity-strength-insufficient",
            "detail":"direct policy publication requires the entry service: no program is installed",
        });
        // The child publishes twice, and each refusal states its cause.
        assert_eq!(reports, [expected.clone(), expected]);
    }

    /// A service that answers does not make another boundary separate. For the declared
    /// one the marker decides next, which has a name on a host with a measured form.
    ///
    /// ´test:unit:windows-snapshot-judges-the-boundary-before-the-service´
    #[test]
    fn windows_snapshot_judges_the_boundary_before_the_service() {
        let mut fixture = Fixture::new();
        let policy = tier(&fixture, &private());
        for (boundary, declared) in [(Boundary::Owner, "owner"), (Boundary::Lock, "lock")] {
            for service in [
                answers::yes,
                answers::no as crate::credential::ServiceQuestion,
            ] {
                fixture.store.boundary = boundary;
                fixture.store.service = service;
                let error = fixture
                    .store
                    .publish_snapshot()
                    .expect_err("shared identity");
                assert_eq!(
                    (error.status, error.line()),
                    (
                        2,
                        format!(
                            "identity-strength-insufficient: direct policy publication requires the entry service; loop alpha declares {declared}"
                        )
                    )
                );
            }
        }
        assert!(!policy.join("snapshot.json").exists());

        fixture.store.boundary = Boundary::EntryService;
        fixture.store.service = answers::yes;
        let identity = fixture.store.loop_identity();
        match Principal::for_role("alpha", Role::Loop) {
            Ok(marker) => assert_eq!(identity.expect("named marker"), marker),
            Err(_) => assert_eq!(
                identity.expect_err("unnamed marker").kind,
                "identity-strength-insufficient"
            ),
        }
    }

    /// ´test:unit:windows-snapshot-refuses-a-boundary-that-changed-while-open´
    #[test]
    fn windows_snapshot_refuses_a_boundary_that_changed_while_open() {
        let root = tempfile::tempdir().expect("fixture");
        let nested = |names: &[&str]| {
            names.iter().fold(root.path().to_owned(), |parent, name| {
                let path = parent.join(name);
                if path.exists() {
                    path
                } else {
                    folder(&parent, name, &private())
                }
            })
        };
        nested(&[".var", "loops", "alpha", "runs"]);
        nested(&[".config", "loops", "alpha"]);
        let loops = nested(&[".config", "loops"]);
        let declare = |boundary: &str| {
            let path = loops.join("registry.toml");
            if path.exists() {
                std::fs::remove_file(&path).expect("old registry");
            }
            let text = format!(
                "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = '{boundary}' }}]\n"
            );
            file(&loops, "registry.toml", &private(), text.as_bytes());
        };
        declare("entry-service");
        let store = Store::open_for_snapshot(root.path(), "alpha").expect("store");
        assert_eq!(store.boundary, Boundary::EntryService);
        store.current_snapshot_store().expect("same registry");
        declare("owner");
        let error = store
            .current_snapshot_store()
            .err()
            .expect("another boundary");
        assert_eq!(
            (error.status, error.kind),
            (2, "execute-command-snapshot-identity")
        );
    }

    /// ´test:unit:windows-snapshot-refuses-a-user-number´
    #[test]
    fn windows_snapshot_refuses_a_user_number() {
        let error = Fixture::new().store.snapshot_uid().expect_err("no number");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
    }

    /// ´test:unit:windows-snapshot-refusal-withdraws-the-old-one-and-keeps-the-write´
    #[test]
    fn windows_snapshot_refusal_withdraws_the_old_one_and_keeps_the_write() {
        let fixture = Fixture::new();
        let policy = tier(&fixture, &private());
        let old = file(&policy, "snapshot.json", &private(), b"old");
        let other = file(&policy, "other.json", &private(), b"other");
        fixture
            .store
            .ensure_first_mode("compute")
            .expect("settings are written");
        assert!(fixture.state.join(MODES_FILE).is_file());
        assert!(!old.exists(), "old policy is withdrawn");
        assert!(other.is_file());
        let report = fixture.store.publish_after_write();
        assert_eq!(report["published"], false);
        assert_eq!(report["rule"], "identity-strength-insufficient");
    }

    /// The accepted twin has a reader where the refused tier has a writer.
    ///
    /// ´test:unit:windows-snapshot-withdrawal-refuses-a-foreign-tier´
    #[test]
    fn windows_snapshot_withdrawal_refuses_a_foreign_tier() {
        let owner = || Principal::current().expect("owner");
        let workers = Principal::for_role("alpha", Role::Workers).expect("worker identity");
        for (rule, accepted) in [
            (shared(), true),
            (AccessPolicy::drop_box(owner(), workers), false),
        ] {
            let fixture = Fixture::new();
            let policy = tier(&fixture, &rule);
            let old = file(&policy, "snapshot.json", &private(), b"old");
            let withdrawn = fixture.store.invalidate_snapshot();
            assert_eq!(withdrawn.is_ok(), accepted);
            assert_eq!(old.exists(), !accepted);
        }

        let fixture = Fixture::new();
        let home = folder(fixture.root.path(), "home", &private());
        let target = folder(fixture.root.path(), "target", &private());
        let old = file(&target, "snapshot.json", &private(), b"old");
        junction(&home.join("policy"), &target);
        let error = fixture.store.invalidate_snapshot().expect_err("junction");
        assert_eq!(error.kind, "execute-command-snapshot-custody");
        assert!(old.is_file());
    }

    /// Another identity stands for the loop's own.
    ///
    /// ´test:unit:windows-snapshot-file-carries-the-rule-of-its-readers´
    #[test]
    fn windows_snapshot_file_carries_the_rule_of_its_readers() {
        let root = tempfile::tempdir().expect("fixture");
        let hold = |path: &Path| Dir::open_root(path).expect("held folder");
        for (name, rule, accepted) in [
            ("exact", shared(), true),
            ("subtree", shared().for_subtree(), true),
            ("private", private(), false),
        ] {
            let place = folder(root.path(), name, &rule);
            assert_eq!(
                verify_tier(&hold(&place), &shared()).is_ok(),
                accepted,
                "{name}"
            );
        }

        let place = root.path().join("exact");
        let policy = hold(&place);
        replace_snapshot(&policy, b"first", &shared()).expect("new snapshot");
        let reader = std::fs::File::open(place.join("snapshot.json")).expect("reader");
        replace_snapshot(&policy, b"second", &shared()).expect("replaced snapshot");
        assert_eq!(
            std::io::read_to_string(reader).expect("old content"),
            "first"
        );
        let stored = policy
            .open_file(Path::new("snapshot.json"), Access::Read)
            .expect("snapshot");
        verify_exact(stored.as_handle(), &shared()).expect("readers' rule");
        assert_eq!(
            std::io::read_to_string(stored).expect("new content"),
            "second"
        );
        assert_eq!(policy.read_dir().expect("listing").len(), 1);

        let blocked = folder(root.path(), "blocked", &shared());
        folder(&blocked, "snapshot.json", &private());
        let blocked = hold(&blocked);
        let error = replace_snapshot(&blocked, b"bytes", &shared()).expect_err("taken name");
        assert_eq!(error.kind, "execute-command-snapshot-custody");
        assert_eq!(blocked.read_dir().expect("listing").len(), 1);
    }

    /// ´test:unit:windows-snapshot-waits-for-the-end-of-a-hold´
    #[test]
    fn windows_snapshot_waits_for_the_end_of_a_hold() {
        let root = tempfile::tempdir().expect("fixture");
        let place = folder(root.path(), "policy", &shared());
        let policy = Dir::open_root(&place).expect("held folder");
        let path = place.join("snapshot.json");
        replace_snapshot(&policy, b"first", &shared()).expect("new snapshot");
        holds::hold(&path, holds::Until::GivenUp(1));
        let error = within_hold_limit(Duration::ZERO, || {
            replace_snapshot(&policy, b"second", &shared())
        })
        .expect_err("no wait");
        assert_eq!(error.kind, "execute-command-snapshot-custody");
        assert_eq!(std::fs::read(&path).expect("kept snapshot"), b"first");

        holds::hold(&path, holds::Until::Refused(1));
        replace_snapshot(&policy, b"second", &shared()).expect("snapshot after the hold");
        assert!(!holds::holding());
        assert_eq!(std::fs::read(&path).expect("snapshot"), b"second");
        assert_eq!(policy.read_dir().expect("listing").len(), 1);
    }

    /// Each refused place differs from an accepted one by its link or its writers.
    ///
    /// ´test:unit:windows-rubric-walk-refuses-links-and-foreign-writers´
    #[test]
    fn windows_rubric_walk_refuses_links_and_foreign_writers() {
        let owner = || Principal::current().expect("owner");
        let trusted = trusted_with(owner()).expect("trusted identities");
        let root = tempfile::tempdir().expect("fixture");
        let open = |path: &Path| rubric_file(path, &trusted);
        let refused = |path: &Path| {
            let error = open(path).expect_err("refused rubric");
            assert_eq!((error.status, error.kind), (2, "door-rubric-unavailable"));
        };

        let readable = folder(root.path(), "readable", &shared());
        let path = file(&readable, "door.md", &shared(), b"rubric");
        let text = std::io::read_to_string(open(&path).expect("rubric")).expect("text");
        assert_eq!(text, "rubric");
        refused(&readable.join("absent.md"));
        refused(&readable);
        refused(&readable.join("..").join("readable").join("door.md"));
        refused(Path::new("door.md"));
        junction(&root.path().join("linked"), &readable);
        refused(&root.path().join("linked").join("door.md"));

        let workers = Principal::for_role("alpha", Role::Workers).expect("worker identity");
        let open_folder = folder(
            root.path(),
            "deposit",
            &AccessPolicy::drop_box(owner(), workers),
        );
        refused(&file(&open_folder, "door.md", &shared(), b"rubric"));
        open_to_stranger(&path);
        refused(&path);
    }
}
