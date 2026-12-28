//! Windows siblings of the selection's directory, lock and publication steps.
//!
//! One exact access rule takes the place of owner, mode 0755 and mode 0644: the
//! owner holds everything and named readers read. The directory and each file in
//! it carry that rule themselves. A publication requests write-through from the
//! host; what survives a power loss is unmeasured, so no step here claims it.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::windows::io::AsHandle;
use std::path::{Component, Path, Prefix};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_new_with, verify_exact,
};
use superloop_cli_common::platform::dir::{
    Access, Dir, DirError, FileIdentity, Kind, identity, link_count,
};
use superloop_cli_common::platform::identity::{IdentityError, Principal};
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};
use superloop_cli_common::platform::{SystemError, validate_component};

use super::{
    AdmittedSelection, InvocationIdentity, MAX_SELECTION_BYTES, NEXT_PUBLICATION, SelectionBody,
    SelectionEnvelope, SelectionFailure, SelectionFailureKind, SelectionRoot, StoreRegistration,
    busy, decode_selection, encode_selection, invalid, selection_filename,
};
use crate::registry::hold_trusted_directory;

/// Subject of a refusal that precedes any store name.
const REGISTRATION: &str = "registration";

/// Longest wait of one publication for a program that holds the selection document.
///
/// The publisher keeps the publication lock meanwhile, so the order of the publications
/// stays and an admission is refused as busy. The host's own hold on a fresh file can last
/// for minutes; the publication then ends as busy too, and the recorded maintenance resumes.
const HELD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// A directory held by handle. It keeps its name and place while it is held.
pub type HeldDirectory = Arc<Dir>;

/// Volume and file number of an open object.
pub(super) type ObjectIdentity = FileIdentity;

pub(super) fn object_identity(object: &impl AsHandle) -> Result<ObjectIdentity, SystemError> {
    identity(object.as_handle())
}

/// Another owner of the same held directory. The Unix sibling can fail.
#[allow(clippy::unnecessary_wraps)]
pub(super) fn share_directory(directory: &HeldDirectory) -> io::Result<HeldDirectory> {
    Ok(Arc::clone(directory))
}

/// Accept a drive root followed by one or more names that the host stores unchanged.
///
/// A path without a drive, a share, a device path and the verbatim spelling are
/// refused, so one directory has one accepted form up to letter case.
pub(super) fn plain_absolute(path: &Path) -> bool {
    let mut components = path.components();
    let (Some(Component::Prefix(drive)), Some(Component::RootDir)) =
        (components.next(), components.next())
    else {
        return false;
    };
    matches!(drive.kind(), Prefix::Disk(_))
        && components.clone().next().is_some()
        && components
            .all(|part| matches!(part, Component::Normal(name) if validate_component(name).is_ok()))
}

pub(super) fn open_directory(path: &Path, store: &str) -> Result<HeldDirectory, SelectionFailure> {
    Dir::open_root_with(path, Access::Traverse)
        .map(Arc::new)
        .map_err(|_| {
            invalid(
                store,
                "registered root has an unavailable or linked component",
            )
        })
}

pub(super) fn open_selected_root(
    registration: &StoreRegistration,
    selected: &Path,
) -> Result<HeldDirectory, SelectionFailure> {
    let store = &registration.row.name;
    let suffix = selected
        .strip_prefix(&registration.canonical_root)
        .map_err(|_| {
            SelectionFailure::new(
                SelectionFailureKind::Conflict,
                store,
                "selected root is outside the registered store",
            )
        })?;
    if suffix.as_os_str().is_empty() {
        return Ok(Arc::clone(&registration.root));
    }
    registration
        .root
        .open_dir(suffix, Access::Traverse)
        .map(Arc::new)
        .map_err(|_| {
            invalid(
                store,
                "selected root cannot be opened beneath registered root",
            )
        })
}

/// Take a shared lock through the file's own handle.
///
/// The host blocks access to a locked range, so the lock files stay empty and are
/// never read. An ended process loses its locks without a named time.
pub(super) fn lock_shared(file: &File, nonblocking: bool) -> io::Result<()> {
    if nonblocking {
        Ok(file.try_lock_shared()?)
    } else {
        file.lock_shared()
    }
}

/// Take the exclusive lock by the rule of [`lock_shared`]; reading rights suffice.
pub(super) fn lock_exclusive(file: &File, nonblocking: bool) -> io::Result<()> {
    if nonblocking {
        Ok(file.try_lock()?)
    } else {
        file.lock()
    }
}

pub(super) fn unlock(file: &File) -> io::Result<()> {
    file.unlock()
}

/// Child handoff of an admission. No value exists on Windows, because
/// [`AdmittedSelection::admit_descendant`] refuses every handoff.
#[allow(clippy::empty_enums)]
#[derive(Debug)]
pub enum DescendantHandoff {}

impl AdmittedSelection {
    /// Refuse to pass the held lease to a child.
    ///
    /// The lease is a byte-range lock, and the host ends such a lock with the process that
    /// took it, also while a child still has the inherited handle. The platform layer's
    /// `InheritableLease` passes on without a gap, but it is the share mode of a lock file of
    /// its own, which every admission and every exclusive wait would have to hold instead of
    /// this lock. The admission stays held and can still be released.
    ///
    /// # Errors
    /// Always: `Conflict` for a program outside the pinned set, otherwise
    /// `HostUnsupported`.
    pub fn admit_descendant(
        &self,
        invocation: &InvocationIdentity,
    ) -> Result<DescendantHandoff, SelectionFailure> {
        let store = &self.selection.body.registry_identity;
        if !self
            .programs
            .programs
            .iter()
            .any(|candidate| candidate.identity == *invocation)
        {
            return Err(SelectionFailure::new(
                SelectionFailureKind::Conflict,
                store,
                "requested child is not in the admitted program set",
            ));
        }
        Err(SelectionFailure::new(
            SelectionFailureKind::HostUnsupported,
            store,
            "a descendant admission requires a lease that outlives this process; the held byte-range lock ends with it",
        ))
    }
}

fn lock_filename(store: &str, role: &str) -> String {
    format!("{store}.selection.{role}.lock")
}

/// Name an open refusal. An excluded name keeps the reason of the name rule.
fn open_refusal(store: &str, error: &DirError, otherwise: &str) -> SelectionFailure {
    match error {
        DirError::Busy => busy(store),
        DirError::NameRefused(reason) => invalid(store, &reason.to_string()),
        _ => invalid(store, otherwise),
    }
}

/// Remove the new, empty file that a mismatch of its stored rule leaves behind.
///
/// Another failure to create it says nothing about who made the file at this name.
fn discard_mismatched_temporary(directory: &Dir, name: &OsStr, error: &PublishError) {
    if matches!(error, PublishError::Access(AccessError::Mismatch { .. })) {
        let _removed = directory.remove(name, Kind::File);
    }
}

impl SelectionRoot {
    /// Open the derived owner-side selection root, not an ordinary input path.
    ///
    /// The directory must carry exactly `AccessPolicy::public_read(owner, readers)`
    /// for the object alone, and so must every file in it. The caller names the
    /// readers; there is no entry for the whole host. The drive root and every
    /// ancestor below it must be replaceable by the owner, administrators and
    /// `SYSTEM` only; the host's installer may own the drive root. The held
    /// directory cannot be moved or replaced afterwards.
    ///
    /// # Errors
    /// Refuses an absent root, links, replaceable ancestors and any other rule by
    /// their own class.
    pub fn open_bound(
        path: &Path,
        owner: Principal,
        readers: &[Principal],
    ) -> Result<Self, SelectionFailure> {
        if !plain_absolute(path) {
            return Err(invalid(
                REGISTRATION,
                "selection root must be a plain absolute path",
            ));
        }
        let unreadable = |_: IdentityError| invalid(REGISTRATION, "selection root metadata");
        let trusted = [
            owner.clone(),
            Principal::system().map_err(unreadable)?,
            Principal::administrators().map_err(unreadable)?,
        ];
        let held = hold_trusted_directory(path, &trusted).map_err(|(directory, error)| {
            let detail = match error {
                AccessError::Dir(DirError::NotFound) => {
                    return SelectionFailure::new(
                        SelectionFailureKind::Missing,
                        REGISTRATION,
                        format!(
                            "selection directory {} is absent; ask the deployment owner to establish it",
                            path.display()
                        ),
                    );
                }
                AccessError::Dir(_) => "selection root has an unavailable or linked component",
                AccessError::UntrustedReplacer { .. } if directory == path => {
                    "selection root must carry its exact rule: others can replace it"
                }
                AccessError::UntrustedReplacer { .. } => "selection root has a replaceable ancestor",
                _ => "selection root metadata",
            };
            invalid(REGISTRATION, detail)
        })?;
        let rule = AccessPolicy::public_read(owner, readers.iter().cloned());
        verify_exact(held.as_handle(), &rule).map_err(|error| {
            invalid(
                REGISTRATION,
                &format!("selection root must carry its exact rule: {error}"),
            )
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            directory: Arc::new(held),
            rule,
        })
    }

    /// Open one file of this directory and check its single name and exact rule.
    fn open_published(
        &self,
        store: &str,
        name: &str,
        unopened: &str,
        unsafe_form: &str,
    ) -> Result<Option<File>, SelectionFailure> {
        let file = match self.directory.open_file(Path::new(name), Access::Read) {
            Ok(file) => file,
            Err(DirError::NotFound) => return Ok(None),
            Err(error) => return Err(open_refusal(store, &error, unopened)),
        };
        if !link_count(file.as_handle()).is_ok_and(|names| names == 1) {
            return Err(invalid(store, unsafe_form));
        }
        verify_exact(file.as_handle(), &self.rule)
            .map_err(|error| invalid(store, &format!("{unsafe_form}: {error}")))?;
        Ok(Some(file))
    }

    pub(super) fn read_document_bytes(
        &self,
        store: &str,
    ) -> Result<Option<Vec<u8>>, SelectionFailure> {
        let Some(file) = self.open_published(
            store,
            &selection_filename(store),
            "selection document cannot be opened safely",
            "selection is not a single regular file with the directory's exact rule",
        )?
        else {
            return Ok(None);
        };
        let mut source = Vec::new();
        file.take(MAX_SELECTION_BYTES + 1)
            .read_to_end(&mut source)
            .map_err(|_| invalid(store, "selection document cannot be read"))?;
        Ok(Some(source))
    }

    pub(super) fn selection_exists(&self, store: &str) -> Result<bool, SelectionFailure> {
        match self
            .directory
            .open_file(Path::new(&selection_filename(store)), Access::Traverse)
        {
            Ok(_) => Ok(true),
            Err(DirError::NotFound) => Ok(false),
            Err(error) => Err(open_refusal(
                store,
                &error,
                "selection document cannot be inspected safely",
            )),
        }
    }

    pub(super) fn open_lock(&self, store: &str, role: &str) -> Result<File, SelectionFailure> {
        self.open_published(
            store,
            &lock_filename(store, role),
            "stable selection lock file is unsafe or cannot be opened",
            "selection lock must be a single regular file with the directory's exact rule",
        )?
        .ok_or_else(|| {
            SelectionFailure::new(
                SelectionFailureKind::Missing,
                store,
                "stable selection lock is absent; establish dispatch in the store conversion window",
            )
        })
    }

    /// Create an absent stable lock file, which carries its rule from the start.
    ///
    /// The host offers no separate synchronization of the directory entry. A lock
    /// file lost with it is refused as missing, never replaced by a reader.
    pub(super) fn ensure_lock(&self, store: &str, role: &str) -> Result<(), SelectionFailure> {
        match self.open_lock(store, role) {
            Err(error) if error.kind() == SelectionFailureKind::Missing => {}
            existing => return existing.map(drop),
        }
        create_new_with(
            &self.directory,
            OsStr::new(&lock_filename(store, role)),
            &self.rule,
        )
        .map_err(|_| invalid(store, "stable selection lock file cannot be established"))?
        .sync_all()
        .map_err(|_| invalid(store, "selection lock sync failed"))?;
        self.open_lock(store, role).map(drop)
    }

    /// Write a complete sibling that carries its final rule from the start. The
    /// publication flushes it.
    pub(super) fn prepare_selection_temporary(
        &self,
        body: &SelectionBody,
    ) -> Result<(String, Vec<u8>), SelectionFailure> {
        let store = &body.registry_identity;
        let bytes = encode_selection(body.clone())?;
        let temporary_name = format!(
            ".{store}.selection.{}-{}.tmp",
            std::process::id(),
            NEXT_PUBLICATION.fetch_add(1, Ordering::Relaxed)
        );
        stage(
            &self.directory,
            OsStr::new(&temporary_name),
            &bytes,
            &self.rule,
        )
        .map_err(|error| {
            discard_mismatched_temporary(&self.directory, OsStr::new(&temporary_name), &error);
            invalid(
                store,
                match error {
                    PublishError::System(_) => "selection temporary write failed",
                    _ => "selection temporary cannot be established",
                },
            )
        })?;
        Ok((temporary_name, bytes))
    }

    /// The held directory once more, with the right to change its entries, which
    /// readers lack.
    fn writable(&self, store: &str) -> Result<Dir, SelectionFailure> {
        let refusal = || {
            invalid(
                store,
                "selection directory cannot be opened for publication",
            )
        };
        let directory = Dir::open_root_with(&self.path, Access::Write).map_err(|_| refusal())?;
        match (
            object_identity(&directory),
            object_identity(&self.directory),
        ) {
            (Ok(opened), Ok(held)) if opened == held => Ok(directory),
            _ => Err(refusal()),
        }
    }

    /// Replace or first establish the document in one step.
    ///
    /// Readers that opened the old document keep reading it. A program that holds
    /// it without sharing deletion delays the replacement, which after [`HELD_WAIT`]
    /// ends in `Busy` with the old document in place.
    pub(super) fn write_selection(
        &self,
        body: &SelectionBody,
        absent: bool,
    ) -> Result<SelectionEnvelope, SelectionFailure> {
        let store = &body.registry_identity;
        let directory = self.writable(store)?;
        let (temporary_name, bytes) = self.prepare_selection_temporary(body)?;
        let document = selection_filename(store);
        let existing = if absent {
            Existing::Refuse
        } else {
            Existing::Replace
        };
        let published = repeat_while_busy(HELD_WAIT, || {
            publish(
                &directory,
                OsStr::new(&temporary_name),
                OsStr::new(&document),
                existing,
                true,
            )
        });
        if let Err(error) = published {
            let _removed = directory.remove(OsStr::new(&temporary_name), Kind::File);
            return Err(match error {
                PublishError::Busy { .. } => SelectionFailure::new(
                    SelectionFailureKind::Busy,
                    store,
                    "another process holds the selection document; close it and resume recorded maintenance",
                ),
                error if error.is_unsettled() => invalid(
                    store,
                    "selection publication may have occurred; resume recorded maintenance",
                ),
                _ => invalid(
                    store,
                    "selection replacement failed; inspect recorded maintenance",
                ),
            });
        }
        decode_selection(&bytes, store)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read as _};
    use std::mem::ManuallyDrop;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessError, AccessPolicy, Reach, Rights, create_dir_with, create_new_with,
        grant,
    };
    use superloop_cli_common::platform::clock::awake_clock;
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};
    use superloop_cli_common::platform::identity::{Principal, Role};
    use superloop_cli_common::platform::publish::PublishError;

    use super::super::{
        AdmissionState, AdmittedSelection, ExclusionRequest, ExpectedSelection,
        InstallationMaintenanceGuard, InstallationReleaseFailure, InvocationIdentity,
        MaintenanceCause, PinnedInvocation, PinnedProgramSet, ProgramSetRef, ProgramSetResolver,
        PublicationEvent, PublishedExclusion, SavedRoute, SavedServing, SelectionBody,
        SelectionConversionAuthority, SelectionEnvelope, SelectionFailure, SelectionFailureKind,
        SelectionLockRole, SelectionObservation, SelectionPhase, SelectionRoot, SelectionTarget,
        StoreFormat, StoreRegistration, VerifiedSetDescriptor, bind_registered_store, body_bytes,
        decode_selection, encode_selection, selection_filename,
    };
    use super::{
        HELD_WAIT, discard_mismatched_temporary, lock_exclusive, lock_shared, plain_absolute,
    };
    use crate::allocations::tests::junction;

    const STORE: &str = "alpha";
    const LEASE: &str = "alpha.selection.lease.lock";
    const PUBLICATION: &str = "alpha.selection.publication.lock";
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn me() -> Principal {
        Principal::current().expect("own principal")
    }

    /// An identity that no ordinary process of this host carries.
    fn worker() -> Principal {
        Principal::for_role(STORE, Role::Workers).expect("derived principal")
    }

    fn rule() -> AccessPolicy {
        AccessPolicy::public_read(me(), [worker()])
    }

    struct Fixture {
        home: PathBuf,
        state: PathBuf,
        selection: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let home = std::env::temp_dir().join(format!(
                "windows-selection-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let state = home.join("state");
            fs::create_dir_all(state.join("store")).expect("store roots");
            let held = Dir::open_root(&home).expect("held fixture home");
            create_dir_with(&held, OsStr::new("selections"), &rule()).expect("selection root");
            Self {
                selection: home.join("selections"),
                home,
                state,
            }
        }

        /// A fixture with stable locks and an active selection.
        fn serving() -> Self {
            let fixture = Self::new();
            let root = fixture.root();
            for role in ["lease", "publication"] {
                root.ensure_lock(STORE, role).expect("stable lock");
            }
            root.write_selection(&fixture.body(), true)
                .expect("active selection");
            fixture
        }

        fn root(&self) -> SelectionRoot {
            SelectionRoot::open_bound(&self.selection, me(), &[worker()]).expect("selection root")
        }

        fn body(&self) -> SelectionBody {
            body_at(&self.state)
        }

        fn registration(&self) -> StoreRegistration {
            bind_registered_store(
                &registry(),
                &self.home,
                STORE,
                &self.state,
                Arc::new(Dir::open_root(&self.state).expect("held store root")),
            )
            .expect("bound registered store")
        }

        fn document(&self) -> PathBuf {
            self.selection.join(selection_filename(STORE))
        }

        fn stored(&self) -> SelectionEnvelope {
            decode_selection(&fs::read(self.document()).expect("document"), STORE)
                .expect("stored selection")
        }

        fn names(&self) -> Vec<String> {
            let mut names = fs::read_dir(&self.selection)
                .expect("selection directory")
                .map(|entry| {
                    let name = entry.expect("entry").file_name();
                    name.into_string().expect("text name")
                })
                .collect::<Vec<_>>();
            names.sort_unstable();
            names
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.home);
        }
    }

    fn registry() -> crate::Registry {
        crate::registry::parse_registry(
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\n[[loops]]\nname = 'alpha'\nboundary = 'owner'\nlaunch = 'alpha/launch'\n",
        )
        .expect("validated fixture registry")
    }

    fn body_at(root: &Path) -> SelectionBody {
        SelectionBody {
            version: 1,
            registry_identity: STORE.into(),
            registered_root: root.to_path_buf(),
            selected_format: StoreFormat::SerialV1,
            selected_root: root.join("store"),
            program_set: ProgramSetRef {
                identity: "set-a".into(),
                inventory_sha256: "0".repeat(64),
            },
            revision: 1,
            admission: AdmissionState::Active,
        }
    }

    fn target(body: &SelectionBody, revision: u64) -> SelectionTarget {
        SelectionTarget {
            selected_format: body.selected_format,
            selected_root: body.selected_root.clone(),
            program_set: body.program_set.clone(),
            revision,
        }
    }

    fn helper() -> InvocationIdentity {
        InvocationIdentity {
            program: "helper.exe".into(),
            arguments: vec!["--serve".into()],
        }
    }

    /// Installation, conversion and program owner that confirm every step.
    struct Agreeing;

    impl ProgramSetResolver for Agreeing {
        fn pin(&self, reference: &ProgramSetRef) -> Result<PinnedProgramSet, String> {
            let program = std::env::current_exe()
                .and_then(File::open)
                .map_err(|error| error.to_string())?;
            Ok(PinnedProgramSet::new(
                reference.clone(),
                vec![PinnedInvocation::new(helper(), program)],
            ))
        }
    }

    impl SelectionPhase for Agreeing {
        fn confirms_active(&self, _selection: &SelectionBody) -> Result<(), String> {
            Ok(())
        }
    }

    impl SelectionConversionAuthority for Agreeing {
        fn confirms(&self, _event: PublicationEvent<'_>) -> Result<(), MaintenanceCause> {
            Ok(())
        }
    }

    impl InstallationMaintenanceGuard for Agreeing {
        fn check_held(&self) -> Result<(), MaintenanceCause> {
            Ok(())
        }

        fn verify_set<'g>(
            &'g self,
            reference: &ProgramSetRef,
        ) -> Result<VerifiedSetDescriptor<'g, Self>, MaintenanceCause> {
            VerifiedSetDescriptor::from_prepared(
                self,
                reference.clone(),
                "serial_v1".into(),
                "route-v1".into(),
                vec![helper()],
            )
        }

        fn release(self) -> Result<(), InstallationReleaseFailure> {
            Ok(())
        }
    }

    fn admit(
        root: &SelectionRoot,
        registration: &StoreRegistration,
    ) -> Result<AdmittedSelection, SelectionFailure> {
        root.admit(registration, &Agreeing, &Agreeing)
    }

    /// Publish the recorded exclusion of the stored active selection.
    fn exclude(
        fixture: &Fixture,
        root: &SelectionRoot,
        registration: &StoreRegistration,
    ) -> Result<PublishedExclusion, SelectionFailure> {
        let prior = Box::new(fixture.stored());
        root.publish_excluded(
            registration,
            Agreeing,
            &Agreeing,
            ExclusionRequest {
                target: target(&prior.body, prior.body.revision + 1),
                expected: ExpectedSelection::Exact(prior.clone()),
                maintenance_record: "maintenance-2".into(),
                saved: SavedServing::PriorSelection { selection: prior },
            },
        )
    }

    fn open_lock_file(fixture: &Fixture, name: &str) -> File {
        File::open(fixture.selection.join(name)).expect("independent lock handle")
    }

    fn assert_would_block(result: io::Result<()>) {
        assert_eq!(
            result.expect_err("held lock").kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// ´claim:loophome:windows-selection-documents-have-one-fixed-canonical-body-and-checksum´
    /// ´test:unit:windows-selection-document-fixed-canonical-checksum´
    #[test]
    fn windows_selection_document_fixed_canonical_checksum() {
        let body = body_at(Path::new(r"C:\fixture\state"));
        let canonical = concat!(
            r#"{"admission":{"state":"active"},"#,
            r#""program_set":{"identity":"set-a","inventory_sha256":""#,
            "0000000000000000000000000000000000000000000000000000000000000000",
            r#""},"registered_root":"C:\\fixture\\state","registry_identity":"alpha","#,
            r#""revision":1,"selected_format":"serial_v1","#,
            r#""selected_root":"C:\\fixture\\state\\store","version":1}"#
        );
        assert_eq!(
            body_bytes(&body).expect("canonical body"),
            canonical.as_bytes()
        );
        let encoded = encode_selection(body).expect("fixed selection");
        let decoded = decode_selection(&encoded, STORE).expect("fixed checksum");
        assert_eq!(
            decoded.checksum,
            "eea585c8cd9de16d999a048c4426da03e45841f21add6d134cbc2bbe52d7bbb7"
        );
    }

    /// ´claim:loophome:a-windows-selection-document-takes-only-plain-absolute-drive-paths´
    /// ´test:unit:windows-selection-document-refuses-other-path-forms´
    #[test]
    fn windows_selection_document_refuses_other_path_forms() {
        encode_selection(body_at(Path::new(r"C:\fixture\state"))).expect("plain drive path");
        for path in [
            "/fixture/state",
            r"\fixture\state",
            r"C:fixture\state",
            r"C:\",
            r"\\host\share\state",
            r"\\?\C:\fixture\state",
            r"C:\fixture\..\state",
            r"C:\fixture\state:stream",
            r"C:\fixture\state.",
            r"C:\fixture\nul",
        ] {
            assert!(!plain_absolute(Path::new(path)), "{path}");
            assert_eq!(
                encode_selection(body_at(Path::new(path)))
                    .expect_err(path)
                    .kind(),
                SelectionFailureKind::Invalid
            );
        }
    }

    /// ´claim:loophome:a-damaged-windows-selection-document-is-refused-with-its-reason´
    /// ´test:unit:windows-selection-document-refuses-damaged-grammar-and-body´
    #[test]
    fn windows_selection_document_refuses_damaged_grammar_and_body() {
        let encoded =
            encode_selection(body_at(Path::new(r"C:\fixture\state"))).expect("valid document");
        let source = String::from_utf8(encoded).expect("JSON UTF-8");
        for (from, to, reason) in [
            // A valid body whose checksum belongs to another one.
            (r#""set-a""#, r#""set-b""#, "checksum differs"),
            (
                r"state\\store",
                r"state\\other",
                "does not match store format",
            ),
            (
                r#""checksum":"#,
                r#""checksum":"x","checksum":"#,
                "malformed",
            ),
            (
                r#""version":1"#,
                r#""version":1,"unknown":true"#,
                "malformed",
            ),
        ] {
            let damaged = source.replacen(from, to, 1);
            assert_ne!(damaged, source, "{from}");
            let refusal = decode_selection(damaged.as_bytes(), STORE).expect_err(to);
            assert_eq!(refusal.kind(), SelectionFailureKind::Invalid);
            assert!(refusal.detail().contains(reason), "{refusal}");
        }
    }

    /// ´claim:loophome:a-windows-selected-root-has-the-place-that-its-store-format-fixes´
    /// ´test:unit:windows-selection-document-requires-contained-representation´
    #[test]
    fn windows_selection_document_requires_contained_representation() {
        let encode = |format, selected: &str| {
            let mut body = body_at(Path::new(r"C:\fixture\state"));
            body.selected_format = format;
            body.selected_root = PathBuf::from(selected);
            encode_selection(body)
        };
        let encoded = encode(StoreFormat::SerialV1, r"C:\fixture\state\store").expect("child root");
        assert_eq!(
            decode_selection(&encoded, STORE)
                .expect("checked child root")
                .body
                .selected_root,
            Path::new(r"C:\fixture\state\store")
        );
        encode(StoreFormat::LegacyJournal, r"C:\fixture\state").expect("registered root");
        for selected in [
            r"C:\fixture\state",
            r"C:\fixture\state\store\deeper",
            r"C:\fixture\serial-state",
            r"C:\fixture\state-lookalike\store",
            r"D:\fixture\state\store",
        ] {
            assert_eq!(
                encode(StoreFormat::SerialV1, selected)
                    .expect_err(selected)
                    .kind(),
                SelectionFailureKind::Invalid,
                "{selected}"
            );
        }
    }

    /// ´claim:loophome:a-windows-selection-temporary-is-removed-for-another-rule-but-not-a-taken-name´
    /// ´test:unit:windows-selection-temporary-with-another-rule-is-removed´
    #[test]
    fn windows_selection_temporary_with_another_rule_is_removed() {
        let fixture = Fixture::new();
        let root = fixture.root();
        let name = OsStr::new("temporary");
        drop(create_new_with(&root.directory, name, &rule()).expect("temporary"));
        let taken = PublishError::from(AccessError::from(DirError::AlreadyExists));
        discard_mismatched_temporary(&root.directory, name, &taken);
        assert_eq!(fixture.names(), ["temporary"], "a taken name stays");
        let mismatch = PublishError::from(AccessError::Mismatch {
            expected: "one rule".into(),
            found: "another rule".into(),
        });
        discard_mismatched_temporary(&root.directory, name, &mismatch);
        assert_eq!(fixture.names(), Vec::<String>::new());
    }

    /// ´claim:loophome:a-windows-selection-admission-holds-the-store-root-and-the-lease´
    /// ´test:unit:windows-selection-admission-holds-root-and-lease´
    #[test]
    fn windows_selection_admission_holds_root_and_lease() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let registration = fixture.registration();
        let admission = admit(&root, &registration).expect("admission");
        assert_eq!(
            super::object_identity(admission.selected_root()).expect("held identity"),
            super::object_identity(
                &Dir::open_root(&fixture.state.join("store")).expect("named store")
            )
            .expect("named identity")
        );
        AdmittedSelection::require_context(
            Some(&admission),
            &registration,
            &fixture.body().program_set,
        )
        .expect("matching context");
        fs::rename(fixture.state.join("store"), fixture.state.join("moved"))
            .expect_err("a held store root keeps its name");
        let writer = open_lock_file(&fixture, LEASE);
        assert_would_block(lock_exclusive(&writer, true));
        // The short publication lock is free again after the admission.
        lock_exclusive(&open_lock_file(&fixture, PUBLICATION), true).expect("free publication");
        admission.release().expect("released admission");
        lock_exclusive(&writer, true).expect("lease after the release");
    }

    /// ´claim:loophome:a-windows-store-binding-compares-identities-and-not-spellings´
    /// ´test:unit:windows-selection-binding-compares-root-identity´
    #[test]
    fn windows_selection_binding_compares_root_identity() {
        let fixture = Fixture::new();
        let bind = |held: &Path| {
            bind_registered_store(
                &registry(),
                &fixture.home,
                STORE,
                &fixture.state,
                Arc::new(Dir::open_root(held).expect("held root")),
            )
        };
        // Another spelling of the same directory has the same identity.
        let spelled = fixture.home.join("STATE");
        bind(&spelled).expect("same directory in other letter case");
        assert_eq!(
            bind(&fixture.selection)
                .expect_err("another held root")
                .kind(),
            SelectionFailureKind::Conflict
        );
    }

    /// ´claim:loophome:a-windows-descendant-admission-refuses-by-name-and-keeps-the-lease´
    /// ´test:unit:windows-selection-handoff-refuses-by-name´
    #[test]
    fn windows_selection_handoff_refuses_by_name() {
        let fixture = Fixture::serving();
        let admission = admit(&fixture.root(), &fixture.registration()).expect("admission");
        let refusal = admission
            .admit_descendant(&helper())
            .expect_err("standing refusal");
        assert_eq!(refusal.kind(), SelectionFailureKind::HostUnsupported);
        assert!(
            refusal
                .to_string()
                .contains("host-unsupported: store=alpha: a descendant admission requires "),
            "{refusal}"
        );
        let mut other = helper();
        other.arguments.clear();
        assert_eq!(
            admission
                .admit_descendant(&other)
                .expect_err("vector outside the set")
                .kind(),
            SelectionFailureKind::Conflict
        );
        admission.release().expect("the refusal keeps the lease");
        lock_exclusive(&open_lock_file(&fixture, LEASE), true).expect("released lease");
    }

    /// ´claim:loophome:the-first-windows-exclusion-creates-the-selection-locks-and-a-reader-none´
    /// ´test:unit:windows-selection-first-exclusion-establishes-locks´
    #[test]
    fn windows_selection_first_exclusion_establishes_locks() {
        let fixture = Fixture::new();
        let root = fixture.root();
        let registration = fixture.registration();
        assert!(matches!(
            root.observe_selection_nonblocking(&registration),
            Ok(SelectionObservation::ConfirmedAbsent)
        ));
        assert_eq!(
            admit(&root, &registration)
                .expect_err("no stable lock")
                .kind(),
            SelectionFailureKind::Missing
        );
        assert_eq!(
            fixture.names(),
            Vec::<String>::new(),
            "a reader creates nothing"
        );
        let body = fixture.body();
        let _published = root
            .publish_excluded(
                &registration,
                Agreeing,
                &Agreeing,
                ExclusionRequest {
                    expected: ExpectedSelection::Absent,
                    target: target(&body, 1),
                    maintenance_record: "maintenance-1".into(),
                    saved: SavedServing::OriginalRoutes {
                        inventory: body.program_set.clone(),
                        routes: vec![SavedRoute {
                            participant: "owner".into(),
                            holder: "deployment".into(),
                            registration: "entry".into(),
                            binding_sha256: "2".repeat(64),
                        }],
                    },
                },
            )
            .expect("first exclusion");
        assert_eq!(
            fixture.names(),
            ["alpha.selection.json", LEASE, PUBLICATION]
        );
        // Reading checks the exact rule of the document and of both locks.
        assert_eq!(
            admit(&root, &registration)
                .expect_err("excluded store")
                .kind(),
            SelectionFailureKind::Excluded
        );
    }

    /// ´claim:loophome:windows-selection-publishes-exclusion-candidate-and-activation-in-order´
    /// ´test:unit:windows-selection-follows-the-recorded-transitions´
    #[test]
    fn windows_selection_follows_the_recorded_transitions() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let registration = fixture.registration();
        let exclusive = exclude(&fixture, &root, &registration)
            .expect("exclusion")
            .wait_exclusive(Duration::from_secs(5))
            .expect("drained users");
        let mut next = target(&fixture.body(), 3);
        next.program_set.identity = "set-b".into();
        root.publish_candidate_excluded(
            &registration,
            &Agreeing,
            &Agreeing,
            &exclusive,
            "maintenance-2",
            next.clone(),
        )
        .expect("candidate");
        let references = root
            .references(&registration, &Agreeing)
            .expect("current references");
        assert_eq!(
            references
                .retained_sets
                .iter()
                .map(|set| set.identity.as_str())
                .collect::<Vec<_>>(),
            ["set-b", "set-a"]
        );
        next.revision = 4;
        let active = root
            .publish_active(
                &registration,
                &Agreeing,
                &Agreeing,
                &exclusive,
                "maintenance-2",
                next,
            )
            .expect("activation");
        assert_eq!(fixture.stored(), active);
        exclusive.release().expect("released maintenance");
        let admission = admit(&root, &registration).expect("admission of the new set");
        assert_eq!(admission.programs().reference().identity, "set-b");
        assert_eq!(fixture.names().len(), 3, "no temporary remains");
    }

    /// ´claim:loophome:windows-recovery-replaces-only-the-damaged-selection-it-observed´
    /// ´test:unit:windows-selection-recovery-replaces-a-damaged-document´
    #[test]
    fn windows_selection_recovery_replaces_a_damaged_document() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let registration = fixture.registration();
        let saved = SavedServing::PriorSelection {
            selection: Box::new(fixture.stored()),
        };
        // Writing in place keeps the exact rule, so only the content is damaged.
        fs::write(fixture.document(), b"{").expect("damaged document");
        let observation = root
            .observe_recovery(
                &registration,
                Agreeing,
                &Agreeing,
                target(&fixture.body(), 2),
                "maintenance-2",
                saved,
            )
            .expect("recovery observation");
        let exclusive = root
            .wait_exclusive_lease(&registration, Duration::from_secs(5))
            .expect("drained users");
        let recovered = root
            .recover_excluded(
                &registration,
                &Agreeing,
                &Agreeing,
                &exclusive,
                &observation,
            )
            .expect("recovered exclusion");
        assert!(recovered.prior_refusal().is_some());
        assert_eq!(&fixture.stored(), recovered.selection());
        assert_eq!(
            root.recover_excluded(
                &registration,
                &Agreeing,
                &Agreeing,
                &exclusive,
                &observation
            )
            .expect_err("the observed bytes are gone")
            .kind(),
            SelectionFailureKind::Conflict
        );
    }

    /// ´claim:loophome:a-windows-selection-root-carries-its-exact-access-rule´
    /// ´test:unit:windows-selection-root-requires-its-exact-rule´
    #[test]
    fn windows_selection_root_requires_its_exact_rule() {
        let fixture = Fixture::new();
        drop(fixture.root());
        let error = SelectionRoot::open_bound(&fixture.selection, me(), &[])
            .expect_err("a reader that the rule does not name");
        assert_eq!(error.kind(), SelectionFailureKind::Invalid);
        assert!(error.to_string().contains("access-policy-mismatch"));
        let error = SelectionRoot::open_bound(&fixture.state, me(), &[worker()])
            .expect_err("an ordinary directory");
        assert_eq!(error.kind(), SelectionFailureKind::Invalid);
        let absent = fixture.home.join("absent");
        assert_eq!(
            SelectionRoot::open_bound(&absent, me(), &[worker()])
                .expect_err("absent root")
                .kind(),
            SelectionFailureKind::Missing
        );
        assert!(!absent.exists());
    }

    /// ´claim:loophome:a-windows-selection-root-refuses-an-ancestor-that-others-can-replace´
    /// ´test:unit:windows-selection-root-refuses-untrusted-ancestor´
    #[test]
    fn windows_selection_root_refuses_untrusted_ancestor() {
        let fixture = Fixture::new();
        let allow = |rights| {
            let home = Dir::open_root_with(&fixture.home, Access::Manage).expect("managed home");
            let entry = AccessEntry {
                principal: worker(),
                rights,
                reach: Reach::Object,
            };
            let _mark = grant(home.as_handle(), entry).expect("ancestor entry");
        };
        allow(Rights::Read);
        drop(fixture.root());
        allow(Rights::Modify);
        let error = SelectionRoot::open_bound(&fixture.selection, me(), &[worker()])
            .expect_err("replaceable ancestor");
        assert!(
            error.to_string().contains("replaceable ancestor"),
            "{error}"
        );
    }

    /// ´claim:loophome:a-junction-is-neither-a-windows-selection-root-nor-a-store-root´
    /// ´test:unit:windows-selection-refuses-junctions´
    #[test]
    fn windows_selection_refuses_junctions() {
        let fixture = Fixture::serving();
        let linked = fixture.home.join("linked");
        junction(&linked, &fixture.selection);
        // Control: an ordinary path reaches the document through the junction.
        fs::read(linked.join(selection_filename(STORE))).expect("followed junction");
        assert_eq!(
            SelectionRoot::open_bound(&linked, me(), &[worker()])
                .expect_err("linked root")
                .kind(),
            SelectionFailureKind::Invalid
        );
        let peer = fixture.home.join("peer");
        fs::create_dir(&peer).expect("peer directory");
        fs::remove_dir(fixture.state.join("store")).expect("free store name");
        junction(&fixture.state.join("store"), &peer);
        assert_eq!(
            admit(&fixture.root(), &fixture.registration())
                .expect_err("linked store root")
                .kind(),
            SelectionFailureKind::Invalid
        );
    }

    /// ´claim:loophome:a-windows-selection-reader-refuses-second-names-foreign-rules-and-directories´
    /// ´test:unit:windows-selection-reader-refuses-unsafe-documents´
    #[test]
    fn windows_selection_reader_refuses_unsafe_documents() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let registration = fixture.registration();
        let refused = |reason: &str| {
            assert_eq!(
                root.read_unlocked(&registration).expect_err(reason).kind(),
                SelectionFailureKind::Invalid,
                "{reason}"
            );
        };
        root.read_unlocked(&registration).expect("safe document");
        let second = fixture.home.join("second-name");
        fs::hard_link(fixture.document(), &second).expect("second name");
        refused("two names");
        fs::remove_file(&second).expect("remove the second name");
        root.read_unlocked(&registration)
            .expect("single name again");
        let bytes = fs::read(fixture.document()).expect("document bytes");
        fs::remove_file(fixture.document()).expect("remove the document");
        assert_eq!(
            root.read_unlocked(&registration)
                .expect_err("absent document")
                .kind(),
            SelectionFailureKind::Missing
        );
        // The same bytes, with the rule that an ordinary program leaves.
        fs::write(fixture.document(), bytes).expect("foreign document");
        refused("foreign rule");
        fs::remove_file(fixture.document()).expect("remove the foreign document");
        fs::create_dir(fixture.document()).expect("directory at the document name");
        refused("directory");
    }

    /// ´claim:loophome:a-windows-selection-lock-with-a-foreign-rule-is-refused´
    /// ´test:unit:windows-selection-lock-refuses-foreign-rule´
    #[test]
    fn windows_selection_lock_refuses_foreign_rule() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        fs::remove_file(fixture.selection.join(LEASE)).expect("remove the lease");
        let held = Dir::open_root(&fixture.selection).expect("held selection root");
        create_new_with(&held, OsStr::new(LEASE), &AccessPolicy::owner_only(me()))
            .expect("lease with another rule");
        let refusal = root.ensure_lock(STORE, "lease").expect_err("foreign rule");
        assert_eq!(refusal.kind(), SelectionFailureKind::Invalid);
        assert!(refusal.to_string().contains("access-policy-mismatch"));
        assert_eq!(
            admit(&root, &fixture.registration())
                .expect_err("unsafe lease")
                .kind(),
            SelectionFailureKind::Invalid
        );
    }

    /// ´claim:loophome:a-windows-device-name-is-refused-for-selection-locks-and-documents´
    /// ´test:unit:windows-selection-names-excluded-by-the-host-refuse´
    #[test]
    fn windows_selection_names_excluded_by_the_host_refuse() {
        let fixture = Fixture::new();
        let root = fixture.root();
        for refusal in [
            root.open_lock("nul", "lease").expect_err("device lock"),
            root.read_document_bytes("nul")
                .expect_err("device document"),
            root.selection_exists("nul").expect_err("device probe"),
        ] {
            assert!(
                refusal.to_string().contains("name-not-representable"),
                "{refusal}"
            );
        }
        assert_eq!(fixture.names(), Vec::<String>::new());
    }

    /// ´claim:loophome:a-first-windows-publication-never-replaces-an-existing-selection´
    /// ´test:unit:windows-selection-first-publication-keeps-an-existing-document´
    #[test]
    fn windows_selection_first_publication_keeps_an_existing_document() {
        let fixture = Fixture::serving();
        let before = fixture.stored();
        let mut body = fixture.body();
        body.revision = 2;
        assert_eq!(
            fixture
                .root()
                .write_selection(&body, true)
                .expect_err("taken name")
                .kind(),
            SelectionFailureKind::Invalid
        );
        assert_eq!(fixture.stored(), before);
        assert_eq!(fixture.names().len(), 3, "the temporary is removed");
    }

    /// Open the document as a program does that shares reading and writing, not deletion.
    fn occupy(fixture: &Fixture) -> File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(fixture.document())
            .expect("holder")
    }

    /// The hold ends a second after the temporary appears, later than one publication
    /// tries by itself.
    ///
    /// ´claim:loophome:a-windows-selection-publication-outlasts-a-short-hold-on-the-document´
    /// ´test:unit:windows-selection-publication-outlasts-a-short-hold´
    #[test]
    fn windows_selection_publication_outlasts_a_short_hold() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let mut body = fixture.body();
        body.revision = 2;
        let holder = occupy(&fixture);
        let published = std::thread::scope(|scope| {
            let publishing = scope.spawn(|| root.write_selection(&body, false));
            while fixture.names().len() == 3 && !publishing.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(holder);
            publishing.join().expect("thread").expect("replacement")
        });
        assert_eq!(fixture.stored(), published);
        assert_eq!(fixture.names().len(), 3, "no temporary remains");
    }

    /// ´claim:loophome:a-windows-replacement-passes-sharing-readers-and-is-busy-below-other-holders´
    /// ´test:unit:windows-selection-replacement-meets-open-readers´
    #[test]
    fn windows_selection_replacement_meets_open_readers() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let before = fs::read(fixture.document()).expect("first document");
        let mut body = fixture.body();
        body.revision = 2;
        let mut reader = File::open(fixture.document()).expect("reader that shares deletion");
        let second = root
            .write_selection(&body, false)
            .expect("replacement below a reader");
        let mut seen = Vec::new();
        reader.read_to_end(&mut seen).expect("old content");
        assert_eq!(seen, before);
        assert_eq!(fixture.stored(), second);
        let holder = occupy(&fixture);
        body.revision = 3;
        let started = awake_clock().expect("clock");
        assert_eq!(
            root.write_selection(&body, false)
                .expect_err("held document")
                .kind(),
            SelectionFailureKind::Busy
        );
        assert!(awake_clock().expect("clock") >= started + HELD_WAIT);
        assert_eq!(fixture.stored(), second);
        assert_eq!(fixture.names().len(), 3, "the temporary is removed");
        drop(holder);
        root.write_selection(&body, false)
            .expect("replacement after the holder");
    }

    /// ´claim:loophome:a-leftover-windows-selection-temporary-blocks-no-later-publication´
    /// ´test:unit:windows-selection-survives-an-interrupted-publication´
    #[test]
    fn windows_selection_survives_an_interrupted_publication() {
        let fixture = Fixture::serving();
        let before = fixture.stored();
        let mut body = fixture.body();
        body.revision = 2;
        let (temporary, _bytes) = fixture
            .root()
            .prepare_selection_temporary(&body)
            .expect("temporary of a stopped publisher");
        assert!(fixture.names().contains(&temporary));
        let root = fixture.root();
        let registration = fixture.registration();
        assert_eq!(
            root.read_unlocked(&registration).expect("old document"),
            before
        );
        let published = exclude(&fixture, &root, &registration).expect("later publication");
        assert_eq!(&fixture.stored(), published.selection());
    }

    /// ´claim:loophome:a-windows-lease-wait-times-out-and-leaves-a-resumable-exclusion´
    /// ´test:unit:windows-selection-lease-wait-ends-by-name´
    #[test]
    fn windows_selection_lease_wait_ends_by_name() {
        let fixture = Fixture::serving();
        let root = fixture.root();
        let registration = fixture.registration();
        let admission = admit(&root, &registration).expect("admitted user");
        let error = exclude(&fixture, &root, &registration)
            .expect("exclusion beside an admitted user")
            .wait_exclusive(Duration::from_millis(60))
            .expect_err("user still admitted");
        assert_eq!(error.kind(), SelectionFailureKind::LeaseTimeout);
        assert!(matches!(
            fixture.stored().body.admission,
            AdmissionState::Excluded { .. }
        ));
        admission.release().expect("released user");
        root.resume_excluded(&registration, Agreeing, &Agreeing, "maintenance-2")
            .expect("resumed exclusion")
            .wait_exclusive(Duration::from_secs(5))
            .expect("drained users")
            .release()
            .expect("released maintenance");
    }

    /// ´claim:loophome:a-failed-windows-lease-release-is-reported-with-its-role´
    /// ´test:unit:windows-selection-failed-unlock-is-reported´
    #[test]
    fn windows_selection_failed_unlock_is_reported() {
        let fixture = Fixture::serving();
        let admission = admit(&fixture.root(), &fixture.registration()).expect("admission");
        // The host refuses to release a lock that the handle no longer holds.
        admission
            .lease
            .file
            .as_ref()
            .expect("held lease")
            .unlock()
            .expect("first release");
        let failure = admission.release().expect_err("second release");
        assert_eq!(failure.kind(), SelectionFailureKind::ReleaseFailed);
        assert_eq!(
            failure.release_failures()[0].role(),
            SelectionLockRole::LifetimeShared
        );
    }

    /// The child holds the lease until its process ends, without releasing it.
    ///
    /// ´claim:loophome:windows-selection-locks-exclude-processes-and-end-with-their-holder´
    /// ´test:unit:windows-selection-lock-excludes-another-process´
    #[test]
    fn windows_selection_lock_excludes_another_process() {
        const FIXTURE: &str = "LOOP_HOME_SELECTION_LOCK_FIXTURE";
        if let Some(directory) = std::env::var_os(FIXTURE).map(PathBuf::from) {
            let open = |name| File::open(directory.join(name)).expect("inherited fixture");
            assert_would_block(lock_shared(&open(PUBLICATION), true));
            let lease = ManuallyDrop::new(open(LEASE));
            lock_exclusive(&lease, true).expect("lease in the child");
            fs::write(directory.join("held"), b"").expect("held mark");
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while !directory.join("seen").exists() {
                assert!(std::time::Instant::now() < deadline, "parent never looked");
                std::thread::sleep(Duration::from_millis(5));
            }
            return;
        }
        let fixture = Fixture::serving();
        let root = fixture.root();
        let publication = open_lock_file(&fixture, PUBLICATION);
        lock_exclusive(&publication, true).expect("publication in the parent");
        let mut child = Command::new(std::env::current_exe().expect("test image"))
            .args([
                "program_selection::windows::tests::windows_selection_lock_excludes_another_process",
                "--exact",
            ])
            .env(FIXTURE, &fixture.selection)
            .spawn()
            .expect("child test");
        while !fixture.selection.join("held").exists() {
            assert!(
                child.try_wait().expect("child state").is_none(),
                "the child ended before it held the lease"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let lease = open_lock_file(&fixture, LEASE);
        assert_would_block(lock_shared(&lease, true));
        fs::write(fixture.selection.join("seen"), b"").expect("seen mark");
        assert!(child.wait().expect("child end").success());
        // The host names no time for the release, so the wait is bounded.
        let _exclusive = root
            .wait_exclusive_lease(&fixture.registration(), Duration::from_secs(10))
            .expect("lease after the holder's end");
    }
}
