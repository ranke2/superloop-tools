//! Held objects of one user account, judged by access rule and file identity.
//!
//! A user number becomes an owner role, a mode becomes a named rule, and an object is
//! recognized by its volume and 128-bit file identity. A rule grants rights to an
//! account and separates none of its programs from another.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::windows::fs::MetadataExt as _;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError};
use superloop_cli_common::platform::handle::{adopt_dir, handle_rights};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Strength, owner_and_host, require_strength,
};
use superloop_cli_common::platform::unit::{StartRecord, Unit, spawn};

use super::{
    Configuration, Entry, Error, Kind, MANIFEST_VERSION, Manifest, Policy, Requirement, Result,
    Transport, identifier,
};
use crate::registry::hold_trusted_directory;

/// Attribute of links, mount points and other reparse points. The host hides the mark
/// of a cloud placeholder from this reading; the platform's opens see it.
const REPARSE_POINT: u32 = 0x400;

/// Role of an object's owner in a declaration. Identifiers never leave the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerRole {
    /// The user of the declaring and of the receiving process.
    Owner,
    /// `SYSTEM` or the administrators.
    System,
}

/// Identity measured on a held host object.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub purpose: String,
    /// Position in the passed handle list.
    pub slot: u32,
    pub kind: Kind,
    /// Volume serial number, 16 hexadecimal digits.
    pub volume: String,
    /// File identity on the volume, 32 hexadecimal digits.
    pub file_id: String,
    pub owner_role: OwnerRole,
}

impl Record {
    fn same_object(&self, other: &Self) -> bool {
        (&self.volume, &self.file_id) == (&other.volume, &other.file_id)
    }
}

/// Ownership selected by the receiver's operation and protected grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The user of the calling process.
    Host,
    /// The declared loop's own identity, which only an entry service would issue. Every
    /// use refuses with `identity-strength-insufficient`.
    Loop,
    /// A file that `SYSTEM` or the administrators own; never a directory.
    SystemFile,
}

/// Access rule selected by the operation, not by the declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModePolicy {
    /// Modes 0700, 0600 and 0400: exactly the owner's entry, protected from
    /// inheritance. The rule has no read-only form, because the owner can always
    /// change it.
    OwnerOnly,
    /// Modes 0755 and 0644: anyone may read, and nobody but the user, `SYSTEM` and
    /// administrators can replace the object. For a system file the user cannot either.
    TrustedWriters,
    /// `TrustedWriters` for a program file. Its handle carries no content rights;
    /// [`Anchor::start`] checks that the file is an executable image.
    Executable,
}

/// A held object as it enters or leaves a bundle.
///
/// Only this module makes objects that count as opened here. A handle from elsewhere
/// enters through `From` and is admitted with exactly the rights of its policy.
#[derive(Debug)]
pub struct Object(Source);

#[derive(Debug)]
enum Source {
    /// A directory opened here with [`Access::Traverse`]; children open beneath it.
    Directory(Arc<Dir>),
    /// A file opened here with the rights of its policy.
    File(OwnedHandle),
    /// Any object whose handle was opened elsewhere, with unknown rights.
    Passed(OwnedHandle),
}

impl From<OwnedHandle> for Object {
    fn from(handle: OwnedHandle) -> Self {
        Self(Source::Passed(handle))
    }
}

impl AsHandle for Object {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        match &self.0 {
            Source::Directory(directory) => directory.as_handle(),
            Source::File(handle) | Source::Passed(handle) => handle.as_handle(),
        }
    }
}

impl Object {
    /// The handle for a child's standard stream or inherited list.
    ///
    /// # Errors
    /// Returns the host's error when a directory's handle cannot be duplicated.
    pub fn into_handle(self) -> io::Result<OwnedHandle> {
        match self.0 {
            Source::Directory(directory) => directory.as_handle().try_clone_to_owned(),
            Source::File(handle) | Source::Passed(handle) => Ok(handle),
        }
    }

    /// A second reference to the object. A duplicated handle is not inheritable.
    fn duplicate(&self) -> io::Result<Self> {
        Ok(Self(match &self.0 {
            Source::Directory(directory) => Source::Directory(Arc::clone(directory)),
            Source::File(handle) => Source::File(handle.try_clone()?),
            Source::Passed(handle) => Source::Passed(handle.try_clone()?),
        }))
    }
}

/// The identities against which this process judges objects.
#[derive(Debug)]
struct View {
    /// The user, `SYSTEM` and the administrators, in this order.
    trusted: [Principal; 3],
}

/// Trusted operation and purpose that every refusal of one check names.
#[derive(Clone, Copy)]
struct Scope<'a> {
    operation: &'a str,
    purpose: &'a str,
}

impl Scope<'_> {
    fn refuse(self, kind: &'static str) -> Error {
        Error::new(kind, self.operation, self.purpose)
    }

    fn directory(self, check: &str, cause: &DirError) -> Error {
        let kind = match cause {
            DirError::NotFound => "anchor-missing",
            DirError::LinkRefused(_) | DirError::NameRefused(_) | DirError::PathForm => {
                "anchor-escape"
            }
            DirError::KindMismatch => "anchor-kind",
            _ => "anchor-io",
        };
        self.refuse(kind).because(check, detail(cause))
    }

    fn access(self, check: &str, cause: &AccessError) -> Error {
        match cause {
            AccessError::Dir(cause) => self.directory(check, cause),
            AccessError::Mismatch { .. } | AccessError::UntrustedReplacer { .. } => {
                self.refuse("anchor-mode").because(check, cause)
            }
            _ => self.refuse("anchor-io").because(check, detail(cause)),
        }
    }

    fn io(self, check: &str) -> impl Fn(io::Error) -> Error {
        move |cause| {
            let kind = if cause.kind() == io::ErrorKind::NotFound {
                "anchor-missing"
            } else {
                "anchor-io"
            };
            self.refuse(kind).because(check, cause)
        }
    }

    fn identity(self, cause: &IdentityError) -> Error {
        let kind = match cause {
            IdentityError::StrengthInsufficient { .. }
            | IdentityError::RoleUnavailable(_)
            | IdentityError::EntryAbsent { .. }
            | IdentityError::EntryNotInForce => "identity-strength-insufficient",
            _ => "anchor-io",
        };
        self.refuse(kind).because("process-identity", detail(cause))
    }
}

/// Whether handles for this policy carry no right to read or write content.
fn path_only(policy: Policy) -> bool {
    policy.kind == Kind::Directory || policy.mode == ModePolicy::Executable
}

/// Refuse the combinations that no object can satisfy, before anything is opened.
fn admit_policy(policy: Policy, scope: Scope<'_>) -> Result<()> {
    if policy.mode == ModePolicy::Executable && policy.owner == Owner::Loop {
        return Err(scope.refuse("anchor-owner").because(
            "executable-owner-policy",
            "loop-owned executable is not admitted",
        ));
    }
    if policy.owner == Owner::SystemFile && policy.kind != Kind::File {
        return Err(scope.refuse("anchor-kind").because(
            "system-file-policy",
            "system file proof cannot authorize a directory",
        ));
    }
    if policy.owner == Owner::Loop {
        return Err(scope
            .refuse("identity-strength-insufficient")
            .because("loop-owner", "requires the entry service"));
    }
    Ok(())
}

/// The rights of a handle for this policy.
fn policy_access(policy: Policy) -> Access {
    if path_only(policy) {
        Access::Traverse
    } else {
        Access::Read
    }
}

/// Admit an object whose handle was opened elsewhere. The handle must carry exactly the
/// rights that an open here receives, so none to change the rule or to delete. A directory
/// is opened again through it, and only the own handle is kept.
fn admit_source(object: Object, policy: Policy, scope: Scope<'_>) -> Result<Object> {
    let Source::Passed(handle) = object.0 else {
        return Ok(object);
    };
    let access = policy_access(policy);
    let rights = handle_rights(handle.as_handle()).map_err(|cause| {
        scope
            .refuse("anchor-io")
            .because("handle-rights", detail(&cause))
    })?;
    let kind = match policy.kind {
        Kind::Directory => dir::Kind::Directory,
        Kind::File => dir::Kind::File,
    };
    if !rights.exactly(kind, access) {
        return Err(scope
            .refuse("anchor-kind")
            .because("handle-access", format_args!("expected exactly {access:?}")));
    }
    Ok(Object(match policy.kind {
        Kind::Directory => Source::Directory(Arc::new(
            adopt_dir(handle, access).map_err(|cause| scope.directory("adopt", &cause))?,
        )),
        Kind::File => Source::File(handle),
    }))
}

/// Check link, kind and content rights of a held object and read its identity.
///
/// The host compares a transfer with the handle's rights before it looks at the
/// length, so an empty transfer names the rights and moves nothing. Only the content
/// rights are visible in this way; [`admit_source`] judges all rights of a passed handle.
/// A file of a cloud placeholder or from another file system passes.
fn inspect(
    object: BorrowedHandle<'_>,
    policy: Policy,
    scope: Scope<'_>,
) -> Result<(String, String)> {
    let duplicate = object
        .try_clone_to_owned()
        .map_err(scope.io("handle-duplicate"))?;
    let mut file = File::from(duplicate);
    let metadata = file.metadata().map_err(scope.io("handle-metadata"))?;
    if metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(scope.refuse("anchor-escape"));
    }
    let expected = match policy.kind {
        Kind::Directory => metadata.is_dir(),
        Kind::File => metadata.is_file(),
    };
    if !expected {
        return Err(scope.refuse("anchor-kind").because(
            "handle-kind",
            format_args!(
                "expected={:?} observed={:?}",
                policy.kind,
                metadata.file_type()
            ),
        ));
    }
    let denied = |outcome: &io::Result<usize>| {
        outcome
            .as_ref()
            .is_err_and(|cause| cause.kind() == io::ErrorKind::PermissionDenied)
    };
    let path_only = path_only(policy);
    let (read, write) = (file.read(&mut []), file.write(&[]));
    if !denied(&write)
        || !(if path_only {
            denied(&read)
        } else {
            read.is_ok()
        })
    {
        return Err(scope.refuse("anchor-kind").because(
            "handle-access",
            format_args!("path_only={path_only} read={read:?} write={write:?}"),
        ));
    }
    measured_identity(object, scope)
}

/// The volume and file identity of a held object, in the form of a record.
fn measured_identity(object: BorrowedHandle<'_>, scope: Scope<'_>) -> Result<(String, String)> {
    let (volume, file) = dir::identity(object)
        .map_err(|cause| {
            scope
                .refuse("anchor-io")
                .because("identity", detail(&cause))
        })?
        .parts();
    Ok((format!("{volume:016x}"), format!("{file:032x}")))
}

impl View {
    fn current() -> Result<Self> {
        let scope = Scope {
            operation: "entry",
            purpose: "identity",
        };
        Ok(Self {
            trusted: owner_and_host().map_err(|cause| scope.identity(&cause))?,
        })
    }

    /// Check the owner and return its role.
    fn check_owner(
        &self,
        object: BorrowedHandle<'_>,
        policy: Policy,
        recorded: Option<OwnerRole>,
        scope: Scope<'_>,
    ) -> Result<OwnerRole> {
        let found = Principal::owner_of(object).map_err(|cause| scope.identity(&cause))?;
        let [user, system @ ..] = &self.trusted;
        let (accepted, role) = match policy.owner {
            Owner::Host => (found == *user, OwnerRole::Owner),
            Owner::SystemFile => (system.contains(&found), OwnerRole::System),
            Owner::Loop => (false, OwnerRole::Owner),
        };
        if !accepted || recorded.is_some_and(|recorded| recorded != role) {
            return Err(scope.refuse("anchor-owner").because(
                "owner-binding",
                format_args!("expected {role:?}, declared {recorded:?}, matches={accepted}"),
            ));
        }
        Ok(role)
    }

    fn check_rule(
        &self,
        object: BorrowedHandle<'_>,
        policy: Policy,
        scope: Scope<'_>,
    ) -> Result<()> {
        let [user, system @ ..] = &self.trusted;
        let replacers = if policy.owner == Owner::SystemFile {
            system.as_slice()
        } else {
            self.trusted.as_slice()
        };
        if policy.mode == ModePolicy::Executable && policy.kind != Kind::File {
            return Err(scope
                .refuse("anchor-mode")
                .because("rule-policy", "a directory is no program"));
        }
        match policy.mode {
            ModePolicy::OwnerOnly => verify_exact(object, &AccessPolicy::owner_only(user.clone())),
            ModePolicy::TrustedWriters | ModePolicy::Executable => {
                verify_only_trusted_can_replace(object, replacers)
            }
        }
        .map_err(|cause| scope.access("rule-policy", &cause))
    }

    /// Check a held object completely and record it.
    fn record(
        &self,
        object: BorrowedHandle<'_>,
        slot: u32,
        policy: Policy,
        scope: Scope<'_>,
    ) -> Result<Record> {
        let (volume, file_id) = inspect(object, policy, scope)?;
        let owner_role = self.check_owner(object, policy, None, scope)?;
        self.check_rule(object, policy, scope)?;
        Ok(Record {
            purpose: scope.purpose.into(),
            slot,
            kind: policy.kind,
            volume,
            file_id,
            owner_role,
        })
    }
}

/// Open one or more plain names below a held directory with the policy's rights.
fn open_child(parent: &Dir, name: &Path, policy: Policy, scope: Scope<'_>) -> Result<Object> {
    let access = policy_access(policy);
    match policy.kind {
        Kind::Directory => parent
            .open_dir(name, access)
            .map(|directory| Source::Directory(Arc::new(directory))),
        Kind::File => parent
            .open_file(name, access)
            .map(|file| Source::File(file.into())),
    }
    .map(Object)
    .map_err(|cause| scope.directory("open-component", &cause))
}

/// Hold the directory of an absolute path after checking every directory on the way.
fn hold_parent(path: &Path, view: &View, scope: Scope<'_>) -> Result<(Dir, PathBuf)> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(scope.refuse("anchor-escape"));
    };
    let held = hold_trusted_directory(parent, &view.trusted).map_err(|(directory, cause)| {
        scope.access(&format!("ancestor {}", directory.display()), &cause)
    })?;
    Ok((held, name.into()))
}

/// Host verifier admitted only for the user's ordinary token.
#[derive(Debug)]
pub struct HostVerifier {
    view: View,
    operation: String,
}

/// Held host object and its measured declaration record.
#[derive(Debug)]
pub struct HostPin {
    record: Record,
    object: Object,
}

impl HostPin {
    #[must_use]
    pub fn record(&self) -> Record {
        self.record.clone()
    }

    #[must_use]
    pub fn into_object(self) -> Object {
        self.object
    }
}

impl AsHandle for HostPin {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.object.as_handle()
    }
}

impl HostVerifier {
    /// Establish the verifier's identity from its own token.
    ///
    /// # Errors
    /// Refuses a confined process with `identity-strength-insufficient`.
    pub fn current() -> Result<Self> {
        let operation = "host";
        let scope = Scope {
            operation,
            purpose: "identity",
        };
        require_strength("anchor", &[Strength::Owner]).map_err(|cause| scope.identity(&cause))?;
        Ok(Self {
            view: View::current()?,
            operation: operation.into(),
        })
    }

    /// Bind subsequent pins to the trusted launcher's operation.
    #[must_use]
    pub fn for_operation(mut self, operation: &str) -> Self {
        self.operation = operation.into();
        self
    }

    fn scope<'a>(&'a self, purpose: &'a str) -> Result<Scope<'a>> {
        let operation = self.operation.as_str();
        if !identifier(purpose) {
            return Err(Error::new("anchor-declaration", operation, "purpose"));
        }
        Ok(Scope { operation, purpose })
    }

    /// Retain an owner-only file already opened beneath a verified host anchor.
    ///
    /// The caller retains responsibility for the preceding anchored path walk. This form
    /// never reopens the path and admits only a regular file through a reading handle.
    /// # Errors
    /// Refuses a foreign file, another rule, a writing handle, or failed duplication.
    pub fn retain_private_file(
        &self,
        file: &OwnedHandle,
        purpose: &str,
        slot: u32,
    ) -> Result<HostPin> {
        let scope = self.scope(purpose)?;
        let policy = Policy {
            kind: Kind::File,
            owner: Owner::Host,
            mode: ModePolicy::OwnerOnly,
        };
        let record = self.view.record(file.as_handle(), slot, policy, scope)?;
        let handle = file.try_clone().map_err(scope.io("handle-duplicate"))?;
        Ok(HostPin {
            record,
            object: handle.into(),
        })
    }

    /// Retain an owner-only file whose handle must not write.
    ///
    /// The access rule has no read-only form for the owner, so the handle alone carries
    /// that property. The check is the one of [`HostVerifier::retain_private_file`]; a
    /// writing handle refuses by the name that the Unix form uses.
    /// # Errors
    /// Refuses a writing handle with `anchor-mode`, and as `retain_private_file` does.
    pub fn retain_readonly_file(
        &self,
        file: &OwnedHandle,
        purpose: &str,
        slot: u32,
    ) -> Result<HostPin> {
        let scope = self.scope(purpose)?;
        let mut writer = File::from(file.try_clone().map_err(scope.io("handle-duplicate"))?);
        if writer.write(&[]).is_ok() {
            return Err(scope
                .refuse("anchor-mode")
                .because("access-mode", "read-only handle required"));
        }
        self.retain_private_file(file, purpose, slot)
    }

    /// Pin an absolute object after checking every host ancestor.
    ///
    /// Nobody but the user, `SYSTEM` and administrators may replace a directory on the
    /// way. The drive root is judged as well, where the host's installer is accepted too.
    /// An object directly below it has no directory of its own and is refused.
    /// # Errors
    /// Refuses links, untrusted ancestors, unsafe kind, owner or rule, and loop owners.
    pub fn pin(&self, path: &Path, purpose: &str, slot: u32, policy: Policy) -> Result<HostPin> {
        let scope = self.scope(purpose)?;
        admit_policy(policy, scope)?;
        let (parent, name) = hold_parent(path, &self.view, scope)?;
        let object = open_child(&parent, &name, policy, scope)?;
        Ok(HostPin {
            record: self.view.record(object.as_handle(), slot, policy, scope)?,
            object,
        })
    }
}

/// Compare a declaration with the trusted operation and the number of passed objects.
fn check_frame(
    manifest: &Manifest,
    objects: usize,
    operation: &str,
    loop_name: &str,
    transport: Transport,
) -> Result<()> {
    let error = |kind| Error::new(kind, operation, "bundle");
    if manifest.operation != operation
        || manifest.loop_name != loop_name
        || manifest.transport != transport
    {
        return Err(error("anchor-declaration"));
    }
    if objects < manifest.records.len() {
        return Err(error("anchor-missing"));
    }
    if objects != manifest.records.len() {
        return Err(error("anchor-transport"));
    }
    Ok(())
}

/// Receiver identity snapshot; a declaration cannot select it.
#[derive(Debug)]
pub struct Receiver {
    view: Arc<View>,
}

impl Receiver {
    /// Read this receiver's own token.
    ///
    /// # Errors
    /// Refuses when the host does not name the process's identities.
    pub fn current() -> Result<Self> {
        Ok(Self {
            view: Arc::new(View::current()?),
        })
    }

    /// Read the bootstrap configuration before deriving further requirements.
    ///
    /// This performs only the bounded grant reads; the original entire bundle
    /// must then pass validate before any operation uses its other objects.
    /// # Errors
    /// Refuses missing or unsafe configuration and inconsistent bundle framing.
    pub fn configuration(
        &self,
        manifest: &Manifest,
        objects: &[Object],
        entry: Entry<'_>,
        optional_ledger: bool,
    ) -> Result<Configuration> {
        let purpose = "configuration";
        let scope = Scope {
            operation: entry.operation,
            purpose,
        };
        manifest.check()?;
        check_frame(
            manifest,
            objects.len(),
            entry.operation,
            entry.loop_name,
            entry.transport,
        )
        .map_err(|cause| cause.context(entry.operation, purpose))?;
        let mut record = manifest
            .records
            .iter()
            .find(|record| record.purpose == purpose)
            .cloned()
            .ok_or_else(|| scope.refuse("anchor-missing"))?;
        let object = objects
            .get(record.slot as usize)
            .ok_or_else(|| scope.refuse("anchor-missing"))?
            .duplicate()
            .map_err(scope.io("configuration-duplicate"))?;
        record.slot = 0;
        let bootstrap = Manifest {
            version: MANIFEST_VERSION,
            transport: entry.transport,
            operation: entry.operation.into(),
            loop_name: entry.loop_name.into(),
            records: vec![record],
        };
        let required = Requirement {
            purpose: purpose.into(),
            policy: CONFIGURATION,
            alias_group: None,
        };
        self.validate(
            &bootstrap,
            vec![object],
            entry.operation,
            entry.loop_name,
            entry.transport,
            &[required],
        )?
        .pop()
        .ok_or_else(|| scope.refuse("anchor-missing"))?
        .read_configuration(optional_ledger)
    }

    /// Validate the complete owned bundle before returning any usable object.
    ///
    /// A received handle is replaced by a duplicate that later children do not inherit.
    /// # Errors
    /// Refuses inconsistent declarations, missing/extra slots and every custody mismatch,
    /// and a handle opened elsewhere whose rights are not exactly those of its policy.
    pub fn validate(
        &self,
        manifest: &Manifest,
        objects: Vec<Object>,
        operation: &str,
        loop_name: &str,
        transport: Transport,
        required: &[Requirement],
    ) -> Result<Vec<Anchor>> {
        manifest.check()?;
        let error = |kind| Error::new(kind, operation, "bundle");
        if required.len() != manifest.records.len() {
            return Err(error("anchor-declaration"));
        }
        check_frame(manifest, objects.len(), operation, loop_name, transport)?;
        // Record purposes and slots are distinct, and both lists are equally long.
        let mut remaining: Vec<_> = objects.into_iter().map(Some).collect();
        let mut anchors: Vec<(Anchor, &Requirement)> = Vec::new();
        for record in &manifest.records {
            let scope = Scope {
                operation,
                purpose: &record.purpose,
            };
            let mut matching = required.iter().filter(|r| r.purpose == record.purpose);
            let (Some(requirement), None) = (matching.next(), matching.next()) else {
                return Err(error("anchor-declaration"));
            };
            if record.kind != requirement.policy.kind {
                return Err(scope.refuse("anchor-declaration"));
            }
            admit_policy(requirement.policy, scope)?;
            let object = remaining
                .get_mut(record.slot as usize)
                .and_then(Option::take)
                .ok_or_else(|| error("anchor-missing"))?
                .duplicate()
                .map_err(|cause| error("anchor-transport").because("handle-duplicate", cause))?;
            let object = admit_source(object, requirement.policy, scope)?;
            let anchor = Anchor {
                object,
                record: record.clone(),
                policy: requirement.policy,
                operation: operation.into(),
                view: Arc::clone(&self.view),
            };
            anchor.revalidate()?;
            if anchors.iter().any(|(other, previous)| {
                other.record.same_object(record)
                    && (requirement.alias_group.is_none()
                        || requirement.alias_group != previous.alias_group)
            }) {
                return Err(error("anchor-declaration"));
            }
            anchors.push((anchor, requirement));
        }
        Ok(anchors.into_iter().map(|(anchor, _)| anchor).collect())
    }
}

/// Policy of the directory that holds registry and ledger.
const CONFIGURATION: Policy = Policy {
    kind: Kind::Directory,
    owner: Owner::Host,
    mode: ModePolicy::OwnerOnly,
};

/// A validated capability; dropping it closes the held handle.
#[derive(Debug)]
pub struct Anchor {
    object: Object,
    record: Record,
    policy: Policy,
    operation: String,
    view: Arc<View>,
}

impl AsHandle for Anchor {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.object.as_handle()
    }
}

impl Anchor {
    fn scope(&self) -> Scope<'_> {
        Scope {
            operation: &self.operation,
            purpose: &self.record.purpose,
        }
    }

    /// The held directory with its operations.
    fn directory(&self) -> Result<&Dir> {
        match &self.object.0 {
            Source::Directory(directory) => Ok(directory),
            Source::File(_) | Source::Passed(_) => Err(self.scope().refuse("anchor-kind")),
        }
    }

    /// The directory's path at the time of the call.
    ///
    /// The held directory keeps its name. The result is an identity word; callers must
    /// bind any subsequent pathname use.
    /// # Errors
    /// Refuses a file, changed custody and an unnamed object.
    pub fn directory_path(&self) -> Result<PathBuf> {
        self.revalidate()?;
        self.directory()?
            .current_path()
            .map_err(|cause| self.scope().directory("directory-path", &cause))
    }

    /// Recheck this held capability without reopening its pathname.
    ///
    /// # Errors
    /// Refuses a changed identity, kind, authorized owner or access rule.
    pub fn revalidate(&self) -> Result<()> {
        let (object, scope) = (self.as_handle(), self.scope());
        let (volume, file_id) = inspect(object, self.policy, scope)?;
        if (&volume, &file_id) != (&self.record.volume, &self.record.file_id) {
            return Err(scope.refuse("anchor-identity"));
        }
        let recorded = Some(self.record.owner_role);
        self.view
            .check_owner(object, self.policy, recorded, scope)?;
        self.view.check_rule(object, self.policy, scope)
    }

    /// Start this held program as the first process of a new unit.
    ///
    /// Windows starts programs by path only. The path in `record` counts as this program
    /// if nobody outside the trusted principals can replace a directory on the way and
    /// its last name is the anchored file itself, not a link to it. The file is held
    /// against writing, renaming and deletion until the start returns, which also keeps
    /// every directory above in place.
    /// # Errors
    /// Refuses non-executable custody, a link, a path to another file, a writer of the
    /// program, and a failed start.
    pub fn start(&self, record: StartRecord) -> Result<Unit> {
        let scope = self.scope();
        if self.policy.kind != Kind::File || self.policy.mode != ModePolicy::Executable {
            return Err(scope.refuse("anchor-exec"));
        }
        self.revalidate()?;
        let (directory, name) = hold_parent(&record.program, &self.view, scope)?;
        let image = directory
            .hold_file(&name)
            .map_err(|cause| scope.directory("program-hold", &cause))?;
        let (volume, file_id) = measured_identity(image.as_handle(), scope)?;
        if (&volume, &file_id) != (&self.record.volume, &self.record.file_id) {
            return Err(scope.refuse("anchor-identity"));
        }
        spawn(record).map_err(|cause| {
            scope
                .refuse("anchor-exec")
                .because("program-start", detail(&cause))
        })
    }

    /// Duplicate this validated capability for the handle list of a child.
    /// The declaration retains the verified identity and names the given position. The
    /// duplicate carries exactly the rights of the held handle, which is what a receiver
    /// in another process requires.
    /// # Errors
    /// Refuses changed custody or a failed handle duplication.
    pub fn relay(&self, slot: u32) -> Result<(Record, Object)> {
        self.revalidate()?;
        let object = self
            .object
            .duplicate()
            .map_err(self.scope().io("relay-duplicate"))?;
        let mut record = self.record.clone();
        record.slot = slot;
        Ok((record, object))
    }

    /// Open and validate each child without reopening the absolute ancestor chain.
    ///
    /// # Errors
    /// Refuses non-normal paths, links and unsafe custody at any component.
    pub fn open_beneath(&self, path: &Path, policy: Policy, parent: ModePolicy) -> Result<Object> {
        self.revalidate()?;
        let scope = self.scope();
        let root = self.directory()?;
        // The component iterator drops empty and inner dot components.
        if path
            .as_os_str()
            .as_encoded_bytes()
            .split(|byte| b"/\\".contains(byte))
            .any(|part| part.is_empty() || part == b"." || part == b"..")
        {
            return Err(scope.refuse("anchor-escape"));
        }
        let (Some(directories), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(scope.refuse("anchor-escape"));
        };
        admit_policy(policy, scope)?;
        let between = Policy {
            kind: Kind::Directory,
            owner: self.policy.owner,
            mode: parent,
        };
        let mut opened: Option<Arc<Dir>> = None;
        for component in directories.components() {
            let held = opened.as_deref().unwrap_or(root);
            let next = open_child(held, component.as_ref(), between, scope)?;
            self.view.record(next.as_handle(), 0, between, scope)?;
            let Source::Directory(directory) = next.0 else {
                return Err(scope.refuse("anchor-kind"));
            };
            opened = Some(directory);
        }
        let held = opened.as_deref().unwrap_or(root);
        let object = open_child(held, name.as_ref(), policy, scope)?;
        self.view.record(object.as_handle(), 0, policy, scope)?;
        Ok(object)
    }

    /// Read ledger and registry through the same owner-only configuration capability.
    ///
    /// The registry may carry the profile's ordinary rule, as in `load_registry`; the
    /// ledger must be owner-only. No home is needed, because the ledger does not depend
    /// on the registry's rows.
    /// # Errors
    /// Refuses unsafe or malformed files; optional absence applies only to the ledger.
    pub fn read_configuration(&self, optional_ledger: bool) -> Result<Configuration> {
        let scope = Scope {
            operation: &self.operation,
            purpose: "configuration",
        };
        let error = || scope.refuse("anchor-declaration");
        if self.record.purpose != scope.purpose || self.policy != CONFIGURATION {
            return Err(error());
        }
        let open = |name: &str, mode| {
            let policy = Policy {
                kind: Kind::File,
                owner: Owner::Host,
                mode,
            };
            self.open_beneath(Path::new(name), policy, ModePolicy::OwnerOnly)?
                .into_handle()
                .map(File::from)
                .map_err(scope.io("file-handle"))
        };
        let mut registry = open("registry.toml", ModePolicy::TrustedWriters)?;
        let registry = crate::registry::load_registry_from_file(&mut registry)
            .map_err(|cause| error().because("registry-parse", cause))?;
        let mut source = String::new();
        match open("allocations.toml", ModePolicy::OwnerOnly) {
            Ok(file) => {
                file.take(crate::allocations::MAX_ALLOCATIONS + 1)
                    .read_to_string(&mut source)
                    .map_err(scope.io("ledger-read"))?;
            }
            Err(cause) if optional_ledger && cause.kind == "anchor-missing" => {}
            Err(cause) => return Err(cause),
        }
        if source.len() as u64 > crate::allocations::MAX_ALLOCATIONS {
            return Err(error().because("ledger-bound", "allocations exceeds its byte bound"));
        }
        let allocations = crate::allocations::Allocations::parse(&source)
            .map_err(|cause| error().because("ledger-parse", cause))?;
        Ok(Configuration {
            registry,
            allocations,
            ledger_source: source,
        })
    }
}

#[cfg(test)]
mod tests;
