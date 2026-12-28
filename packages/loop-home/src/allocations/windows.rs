//! The private, whole-file worker ledger in names and roles.
//!
//! A worker's identity follows from its loop and its own name, so the ledger holds
//! no identifier and no ranges, and two loops cannot collide. For the same reason a
//! read does not consult the registry.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{AccessError, AccessPolicy, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{Principal, Role, owner_and_host, profile_name};

use crate::LoopError;
use crate::registry::{hold_trusted_directory, private_remedy, validate_name};

/// The maximum number of bytes in the allocation ledger.
pub const MAX_ALLOCATIONS: u64 = 65_536;

/// Derive the machine-managed allocation file from the session user's home.
#[must_use]
pub fn allocations_path(home: &Path) -> PathBuf {
    home.join(".config/loops/allocations.toml")
}

/// What one loop's table reserves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopAllocation {
    /// Names of the loop's workers, at least one.
    pub workers: BTreeSet<String>,
    /// Whether the loop and its workers have mailboxes.
    pub mailbox: bool,
}

/// A fully validated allocation ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allocations {
    loops: BTreeMap<String, LoopAllocation>,
}

impl Allocations {
    /// Parse and validate every loop table before any allocation is selected.
    ///
    /// # Errors
    ///
    /// Refuses malformed TOML, unknown keys, which include every numeric range and
    /// identity of a Unix ledger, invalid names, and a repeated or absent worker.
    pub fn parse(source: &str) -> Result<Self, LoopError> {
        let root: toml::Table =
            toml::from_str(source).map_err(|_| LoopError::refusal("malformed allocations.toml"))?;
        let mut allocations = Self::default();
        for (name, value) in root {
            validate_name(&name)?;
            let table = value.as_table().ok_or_else(|| {
                LoopError::refusal(format!("malformed allocation for loop: {name}"))
            })?;
            if let Some(key) = table
                .keys()
                .find(|key| !["workers", "mailbox"].contains(&key.as_str()))
            {
                return Err(LoopError::refusal(format!(
                    "unknown allocation key for loop {name}: {key}"
                )));
            }
            let malformed =
                || LoopError::refusal(format!("missing or malformed workers for loop: {name}"));
            let mut workers = BTreeSet::new();
            for worker in table
                .get("workers")
                .and_then(toml::Value::as_array)
                .ok_or_else(malformed)?
            {
                let worker = worker.as_str().ok_or_else(malformed)?;
                if !workers.insert(worker.to_owned()) {
                    return Err(LoopError::refusal(format!(
                        "duplicate worker for loop {name}: {worker}"
                    )));
                }
            }
            let mailbox = table
                .get("mailbox")
                .map_or(Some(false), toml::Value::as_bool)
                .ok_or_else(|| LoopError::refusal(format!("malformed mailbox for loop: {name}")))?;
            allocations.insert(&name, LoopAllocation { workers, mailbox })?;
        }
        Ok(allocations)
    }

    /// Read a private, regular, bounded ledger through held path components.
    ///
    /// # Errors
    ///
    /// Refuses an absent or unsafe file, and any invalid table in the ledger.
    pub fn read(path: &Path) -> Result<Self, LoopError> {
        Self::read_with_source(path).map(|(allocations, _source)| allocations)
    }

    /// Read the ledger from an already held owner-private configuration root.
    ///
    /// # Errors
    ///
    /// Refuses a different parent, unsafe file, or invalid allocation table.
    pub fn read_beneath(
        path: &Path,
        configuration_root: &Path,
        held_root: &Dir,
    ) -> Result<Self, LoopError> {
        if !path.is_absolute() || path.parent() != Some(configuration_root) {
            return Err(LoopError::refusal(format!(
                "allocations path is outside the held configuration root: {}",
                path.display()
            )));
        }
        Self::parse(&read_held_file(path, configuration_root, held_root, false)?)
    }

    /// Read the validated ledger and retain its exact bytes for a deployment digest.
    ///
    /// # Errors
    ///
    /// Refuses an absent or unsafe file and invalid tables.
    pub fn read_with_source(path: &Path) -> Result<(Self, String), LoopError> {
        let source = read_source(path, false)?;
        Ok((Self::parse(&source)?, source))
    }

    /// Read the ledger or an empty ledger before the first allocation is written.
    ///
    /// # Errors
    ///
    /// Refuses unsafe paths or any invalid table in a present file.
    pub fn read_or_empty(path: &Path) -> Result<Self, LoopError> {
        Self::parse(&read_source(path, true)?)
    }

    /// Return a loop's allocation, or refuse the absent allocation by name.
    ///
    /// # Errors
    ///
    /// Refuses when the named loop has no allocation.
    pub fn require(&self, name: &str) -> Result<&LoopAllocation, LoopError> {
        self.get(name).ok_or_else(|| {
            LoopError::refusal(format!("missing worker allocation for loop: {name}"))
        })
    }

    /// Look up an allocation without requiring it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&LoopAllocation> {
        self.loops.get(name)
    }

    /// Iterate all validated allocations.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &LoopAllocation)> {
        self.loops
            .iter()
            .map(|(name, allocation)| (name.as_str(), allocation))
    }

    /// Add one loop's allocation to a validated ledger.
    ///
    /// # Errors
    ///
    /// Refuses a repeated loop, an invalid loop or worker name, an empty worker list,
    /// and a loop name from which no worker identity can be derived.
    pub fn insert(&mut self, name: &str, allocation: LoopAllocation) -> Result<(), LoopError> {
        validate_name(name)?;
        profile_name(name, Role::Workers)
            .map_err(|error| LoopError::refusal(format!("{error}: {name}")))?;
        if allocation.workers.is_empty() {
            return Err(LoopError::refusal(format!("no workers for loop: {name}")));
        }
        for worker in &allocation.workers {
            validate_name(worker).map_err(|error| {
                LoopError::refusal(format!("invalid worker for loop {name}: {error}"))
            })?;
        }
        if self.loops.contains_key(name) {
            return Err(LoopError::refusal(format!(
                "worker allocation conflicts for loop: {name}"
            )));
        }
        self.loops.insert(name.to_owned(), allocation);
        Ok(())
    }

    /// Record that an allocated loop and its workers have mailboxes. The result says
    /// whether the ledger changed.
    ///
    /// # Errors
    ///
    /// Refuses when the named loop has no allocation.
    pub fn reserve_mailbox(&mut self, name: &str) -> Result<bool, LoopError> {
        self.require(name)?;
        Ok(self
            .loops
            .get_mut(name)
            .is_some_and(|allocation| !std::mem::replace(&mut allocation.mailbox, true)))
    }

    /// Render the complete ledger in stable TOML order.
    #[must_use]
    pub fn to_toml(&self) -> String {
        use std::fmt::Write as _;

        let mut result = String::new();
        for (name, allocation) in &self.loops {
            let workers = allocation.workers.iter().collect::<Vec<_>>();
            // Validated names need no escaping, so their debug form is a TOML array.
            let _written = writeln!(&mut result, "[{name}]\nworkers = {workers:?}");
            if allocation.mailbox {
                result.push_str("mailbox = true\n");
            }
        }
        result
    }
}

fn read_source(path: &Path, absent_ok: bool) -> Result<String, LoopError> {
    if !path.is_absolute() {
        return Err(LoopError::refusal(format!(
            "allocations path is not absolute: {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| LoopError::refusal("allocations path has no parent"))?;
    let unheld = |directory: &Path, error: &AccessError| {
        let remedy = if directory == parent {
            private_remedy(error)
        } else {
            ""
        };
        LoopError::refusal(format!(
            "could not hold allocations directory {}: {error}{remedy}",
            directory.display()
        ))
    };
    let trusted = owner_and_host().map_err(|error| unheld(parent, &error.into()))?;
    let held = hold_trusted_directory(parent, &trusted)
        .map_err(|(directory, error)| unheld(&directory, &error))?;
    read_held_file(path, parent, &held, absent_ok)
}

/// Compare an object's complete rule with that of an owner-private object.
fn verify_private(object: BorrowedHandle<'_>) -> Result<(), AccessError> {
    verify_exact(object, &AccessPolicy::owner_only(Principal::current()?))
}

/// Read the ledger below a held directory. A refusal of either for lacking the owner-only
/// rule names the commands that set it.
fn read_held_file(
    path: &Path,
    parent: &Path,
    held: &Dir,
    absent_ok: bool,
) -> Result<String, LoopError> {
    let name = path
        .file_name()
        .ok_or_else(|| LoopError::refusal("allocations path has no name"))?;
    verify_private(held.as_handle()).map_err(|error| {
        LoopError::refusal(format!(
            "allocations directory must be owner-private: {}: {error}{}",
            parent.display(),
            private_remedy(&error)
        ))
    })?;
    let file = match held.open_file(Path::new(name), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) if absent_ok => return Ok(String::new()),
        Err(error) => {
            let error = AccessError::from(error);
            return Err(LoopError::refusal(format!(
                "could not read allocations {}: {error}{}",
                path.display(),
                private_remedy(&error)
            )));
        }
    };
    verify_private(file.as_handle()).map_err(|error| {
        LoopError::refusal(format!(
            "allocations must be an owner-private file: {}: {error}{}",
            path.display(),
            private_remedy(&error)
        ))
    })?;
    let mut source = String::new();
    file.take(MAX_ALLOCATIONS + 1)
        .read_to_string(&mut source)
        .map_err(|error| {
            LoopError::refusal(format!(
                "could not read allocations {}: {error}",
                path.display()
            ))
        })?;
    if source.len() as u64 > MAX_ALLOCATIONS {
        return Err(LoopError::refusal(format!(
            "allocations exceeds 65536 bytes: {}",
            path.display()
        )));
    }
    Ok(source)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    use super::{Allocations, LoopAllocation, MAX_ALLOCATIONS};
    use crate::driver_launch::tests::set_private;
    use crate::load_registry;
    use crate::registry::SET_PRIVATE;

    const LEDGER: &str = "[alpha]\nworkers = [\"build-1\", \"review\"]\nmailbox = true\n[beta]\nworkers = [\"build-1\"]\n";

    /// Make a junction, the link kind that needs no privilege.
    pub fn junction(link: &Path, target: &Path) {
        // The command reads a forward slash as the start of an option.
        let [link, target] = [link, target].map(|path| path.components().collect::<PathBuf>());
        let linked = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("junction command");
        assert!(linked.status.success(), "{linked:?}");
    }

    fn refusal(source: &str) -> String {
        let failure = Allocations::parse(source).expect_err("invalid ledger");
        assert_eq!(failure.status(), 2);
        failure.message().to_owned()
    }

    fn owner_only() -> AccessPolicy {
        AccessPolicy::owner_only(Principal::current().expect("own identity"))
    }

    /// The owner's rule plus a reader, which no owner-private object may carry.
    fn with_reader() -> AccessPolicy {
        AccessPolicy::owner_and_readers(
            Principal::current().expect("own identity"),
            Principal::system().expect("system identity"),
        )
    }

    /// A directory in the temporary directory that is removed with its content.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("loop-home-{label}-{}", std::process::id()));
            std::fs::create_dir(&path).expect("fresh fixture");
            Self(path)
        }

        /// Create `loops` with the rule and one ledger or registry inside it.
        fn place(
            &self,
            loops: &str,
            directory: &AccessPolicy,
            file: (&str, &AccessPolicy, &[u8]),
        ) -> PathBuf {
            let root = Dir::open_root(&self.0).expect("held fixture");
            let held = create_dir_with(&root, OsStr::new(loops), directory).expect("directory");
            create_new_with(&held, OsStr::new(file.0), file.1)
                .expect("file")
                .write_all(file.2)
                .expect("content");
            self.0.join(loops).join(file.0)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _removed = std::fs::remove_dir_all(&self.0);
        }
    }

    fn read_refusal(path: &Path) -> String {
        let failure = Allocations::read(path).expect_err("unsafe ledger");
        assert_eq!(failure.status(), 2);
        failure.message().to_owned()
    }

    /// ´claim:loophome:windows-ledger-round-trips-names-and-roles-and-names-an-absent-loop´
    /// ´test:unit:windows-ledger-round-trips-names-and-roles´
    #[test]
    fn windows_ledger_round_trips_names_and_roles() {
        let ledger = Allocations::parse(LEDGER).expect("valid ledger");
        assert_eq!(ledger.to_toml(), LEDGER);
        let alpha = ledger.require("alpha").expect("allocated loop");
        assert!(alpha.mailbox && alpha.workers.contains("review"));
        assert!(!ledger.require("beta").expect("allocated loop").mailbox);
        assert_eq!(ledger.iter().count(), 2);
        assert_eq!(
            ledger.require("gamma").expect_err("absent loop").message(),
            "missing worker allocation for loop: gamma"
        );
        assert_eq!(Allocations::parse(""), Ok(Allocations::default()));
    }

    /// ´claim:loophome:windows-ledger-records-a-mailbox-once-and-refuses-an-absent-loop´
    /// ´test:unit:windows-ledger-records-a-mailbox-once´
    #[test]
    fn windows_ledger_records_a_mailbox_once() {
        let mut ledger = Allocations::parse(LEDGER).expect("valid ledger");
        assert_eq!(ledger.reserve_mailbox("alpha"), Ok(false));
        assert_eq!(ledger.to_toml(), LEDGER);
        assert_eq!(ledger.reserve_mailbox("beta"), Ok(true));
        assert_eq!(ledger.reserve_mailbox("beta"), Ok(false));
        let written = Allocations::parse(&ledger.to_toml()).expect("written ledger");
        assert!(written.require("beta").expect("allocated loop").mailbox);
        assert_eq!(
            ledger
                .reserve_mailbox("gamma")
                .expect_err("absent loop")
                .message(),
            "missing worker allocation for loop: gamma"
        );
    }

    /// ´claim:loophome:windows-ledger-names-the-fault-of-each-invalid-table-and-repeated-loop´
    /// ´test:unit:windows-ledger-refuses-every-invalid-table´
    #[test]
    fn windows_ledger_refuses_every_invalid_table() {
        for (source, message) in [
            ("alpha = 1", "malformed allocation for loop: alpha"),
            ("mail_uid = 42000", "bad loop name: mail_uid"),
            ("letters_gid = 42000", "bad loop name: letters_gid"),
            (
                "[alpha]\nuids = { base = 3000, count = 64 }",
                "unknown allocation key for loop alpha: uids",
            ),
            (
                "[alpha]\nworkers = ['a']\nmail_gids = { base = 3000, count = 2 }",
                "unknown allocation key for loop alpha: mail_gids",
            ),
            (
                "[alpha]\nmailbox = true",
                "missing or malformed workers for loop: alpha",
            ),
            (
                "[alpha]\nworkers = [1]",
                "missing or malformed workers for loop: alpha",
            ),
            ("[alpha]\nworkers = []", "no workers for loop: alpha"),
            (
                "[alpha]\nworkers = ['a', 'b', 'a']",
                "duplicate worker for loop alpha: a",
            ),
            (
                "[alpha]\nworkers = ['A']",
                "invalid worker for loop alpha: bad loop name: A",
            ),
            (
                "[alpha]\nworkers = ['nul']",
                "invalid worker for loop alpha: name-not-representable: the name is reserved for a device: nul",
            ),
            (
                "[con]\nworkers = ['a']",
                "name-not-representable: the name is reserved for a device: con",
            ),
            (
                "[alpha]\nworkers = ['a']\nmailbox = 'yes'",
                "malformed mailbox for loop: alpha",
            ),
            (
                "[alpha]\nworkers = ['a']\n[alpha]\nworkers = ['b']",
                "malformed allocations.toml",
            ),
        ] {
            assert_eq!(refusal(source), message, "{source}");
        }
        // The loop name fits a directory but no worker identity.
        let long = "a".repeat(60);
        assert!(
            refusal(&format!("[{long}]\nworkers = ['a']")).starts_with("name-not-representable: ")
        );
        let mut ledger = Allocations::parse(LEDGER).expect("valid ledger");
        let repeated = LoopAllocation {
            workers: ["other".to_owned()].into(),
            mailbox: false,
        };
        assert_eq!(
            ledger
                .insert("alpha", repeated)
                .expect_err("repeated loop")
                .message(),
            "worker allocation conflicts for loop: alpha"
        );
        assert_eq!(ledger.to_toml(), LEDGER);
    }

    /// ´claim:loophome:windows-ledger-reads-only-bounded-files-private-to-the-owner´
    /// ´test:unit:windows-ledger-reads-owner-private-files-only´
    #[test]
    fn windows_ledger_reads_owner_private_files_only() {
        let fixture = Fixture::new("ledger");
        let (private, shared) = (owner_only(), with_reader());
        let name = "allocations.toml";
        let content = LEDGER.as_bytes();
        let path = fixture.place("private", &private, (name, &private, content));
        let expected = Allocations::parse(LEDGER).expect("valid ledger");
        assert_eq!(
            Allocations::read_with_source(&path),
            Ok((expected.clone(), LEDGER.to_owned()))
        );
        let root = path.parent().expect("configuration root");
        let held = Dir::open_root(root).expect("held root");
        assert_eq!(Allocations::read_beneath(&path, root, &held), Ok(expected));
        assert!(Allocations::read_beneath(&path, &fixture.0, &held).is_err());

        let absent = root.join("absent.toml");
        assert_eq!(
            Allocations::read_or_empty(&absent),
            Ok(Allocations::default())
        );
        assert!(read_refusal(&absent).starts_with("could not read allocations "));
        assert!(Allocations::read_or_empty(&fixture.0.join("none").join(name)).is_err());

        let path = fixture.place("shared-file", &private, (name, &shared, content));
        let message = read_refusal(&path);
        assert!(
            message.contains("must be an owner-private file"),
            "{message}"
        );
        assert!(message.contains("access-policy-mismatch"), "{message}");
        assert!(Allocations::read_or_empty(&path).is_err());

        let path = fixture.place("shared-directory", &shared, (name, &private, content));
        let message = read_refusal(&path);
        assert!(
            message.contains("directory must be owner-private"),
            "{message}"
        );

        let limit = usize::try_from(MAX_ALLOCATIONS).expect("small limit");
        let full = fixture.place("full", &private, (name, &private, &vec![b'\n'; limit]));
        assert_eq!(Allocations::read(&full), Ok(Allocations::default()));
        let over = fixture.place("over", &private, (name, &private, &vec![b'\n'; limit + 1]));
        assert!(read_refusal(&over).starts_with("allocations exceeds 65536 bytes: "));

        assert_eq!(
            read_refusal(Path::new("allocations.toml")),
            "allocations path is not absolute: allocations.toml"
        );
    }

    /// The commands on a directory shut registry and ledger that inherited their entries,
    /// and each refusal names the commands until they have run on that object too.
    ///
    /// ´claim:loophome:windows-handmade-tables-load-after-the-commands-that-each-refusal-names´
    /// ´test:unit:windows-handmade-registry-and-ledger-take-the-rule-that-the-refusal-names´
    #[test]
    fn windows_handmade_registry_and_ledger_take_the_rule_that_the_refusal_names() {
        let fixture = Fixture::new("handmade-tables");
        let config = fixture.0.join("config");
        let loops = config.join("loops");
        std::fs::create_dir_all(&loops).expect("handmade directories");
        let registry = loops.join("registry.toml");
        let row = "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }]\n";
        std::fs::write(&registry, row).expect("handmade registry");
        let ledger = loops.join("allocations.toml");
        std::fs::write(&ledger, LEDGER).expect("handmade ledger");
        let registry_refusal = || {
            let failure = load_registry(&registry).expect_err("denied registry");
            assert_eq!(failure.status(), 2);
            failure.message().to_owned()
        };
        load_registry(&registry).expect("registry with the ordinary rule");
        let message = read_refusal(&ledger);
        assert!(
            message.contains("directory must be owner-private"),
            "{message}"
        );
        assert!(message.ends_with(SET_PRIVATE), "{message}");

        set_private(&config);
        let denied = std::fs::read_dir(&loops).expect_err("withdrawn entries");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        for message in [registry_refusal(), read_refusal(&ledger)] {
            assert!(
                message.contains(&format!("directory {}: ", loops.display())),
                "{message}"
            );
            assert!(message.ends_with(SET_PRIVATE), "{message}");
        }

        set_private(&loops);
        for path in [&registry, &ledger] {
            let denied = std::fs::read(path).expect_err("withdrawn entries");
            assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        }
        for message in [registry_refusal(), read_refusal(&ledger)] {
            assert!(message.starts_with("could not read "), "{message}");
            assert!(message.ends_with(SET_PRIVATE), "{message}");
        }
        // A denied ledger is not an absent one.
        assert!(Allocations::read_or_empty(&ledger).is_err());

        set_private(&registry);
        load_registry(&registry).expect("private registry");
        set_private(&ledger);
        assert_eq!(Allocations::read(&ledger), Allocations::parse(LEDGER));

        // A ledger written into the private directory lacks the rule as well.
        let later = loops.join("later.toml");
        std::fs::write(&later, LEDGER).expect("later ledger");
        assert!(read_refusal(&later).ends_with(SET_PRIVATE));
    }

    /// Reads refuse a link on the way and a file or directory that others can replace.
    ///
    /// ´claim:loophome:windows-registry-and-ledger-reads-refuse-links-and-foreign-writers´
    /// ´test:unit:windows-reads-refuse-links-and-replaceable-objects´
    #[test]
    fn windows_reads_refuse_links_and_replaceable_objects() {
        let fixture = Fixture::new("replaceable");
        let private = owner_only();
        let registry = b"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }]\n";
        let workers = Principal::for_role("alpha", Role::Workers).expect("worker identity");
        let open =
            AccessPolicy::drop_box(Principal::current().expect("own identity"), workers.clone());
        let target = fixture.place("target", &private, ("registry.toml", &private, registry));
        load_registry(&target).expect("private registry");
        let ledger = fixture.place(
            "open",
            &open,
            ("allocations.toml", &private, LEDGER.as_bytes()),
        );
        let message = read_refusal(&ledger);
        assert!(message.contains("untrusted-replacer"), "{message}");
        let copy = ledger.with_file_name("registry.toml");
        std::fs::write(&copy, registry).expect("registry copy");
        let failure = load_registry(&copy).expect_err("replaceable directory");
        assert!(
            failure.message().contains("untrusted-replacer"),
            "{failure}"
        );

        let link = fixture.0.join("link");
        junction(&link, target.parent().expect("target directory"));
        let through = link.join("registry.toml");
        assert!(through.is_file());
        for message in [
            load_registry(&through)
                .expect_err("linked registry")
                .message()
                .to_owned(),
            read_refusal(&link.join("allocations.toml")),
        ] {
            assert!(message.contains("is a link"), "{message}");
        }
        std::fs::remove_dir(&link).expect("link removal");

        // A reader of the registry is harmless; a writer refuses it.
        let held = Dir::open_root(target.parent().expect("target directory")).expect("target");
        let file = held
            .open_file(Path::new("registry.toml"), Access::Manage)
            .expect("managed registry");
        for (rights, accepted) in [(Rights::Read, true), (Rights::Modify, false)] {
            let entry = AccessEntry {
                principal: workers.clone(),
                rights,
                reach: Reach::Object,
            };
            let _mark = grant(file.as_handle(), entry).expect("placed entry");
            assert_eq!(load_registry(&target).is_ok(), accepted, "{rights:?}");
        }
    }
}
