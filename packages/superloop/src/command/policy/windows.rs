//! Read policy through held handles for a process that entered the loop.
//!
//! An entered process keeps its owner's user, so custody by that user would let the
//! loop rewrite its own policy. The publisher is therefore the host's `SYSTEM`
//! identity, and the loop's marker only reads.

use std::os::windows::io::AsHandle as _;

use execute_command::snapshot::PolicySnapshot;
use superloop_cli_common::platform::access::{
    AccessPolicy, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, Strength, TokenIdentity, require_strength,
};

use super::*;
use crate::host_refusal::detail;

const SNAPSHOT_BYTES: usize = 8 * 1_048_576;

fn custody(detail: impl std::fmt::Display) -> Error {
    Error::named("execute-command-snapshot-custody", &detail.to_string())
}

/// Keep the refusal word of an identity error as the rule.
fn identity(error: &IdentityError) -> Error {
    let rule = match error {
        IdentityError::StrengthInsufficient { .. }
        | IdentityError::EntryAbsent { .. }
        | IdentityError::EntryNotInForce => "identity-strength-insufficient",
        IdentityError::RoleName => "name-not-representable",
        IdentityError::RoleUnavailable(_) => "host-unsupported",
        _ => Refusal::Authority.name(),
    };
    Error::named(rule, &detail(error))
}

fn opened(error: &DirError) -> Error {
    if matches!(error, DirError::NotFound) {
        Error::named(
            "execute-command-snapshot-absent",
            "the entry service's publisher has written no policy snapshot for this loop",
        )
    } else {
        custody(detail(error))
    }
}

/// Who publishes the policy, and who reads it.
struct Custody {
    publisher: Principal,
    reader: Principal,
}

impl Custody {
    /// Require the marker of this very loop, and a publisher other than the caller.
    fn admit(&self, token: &TokenIdentity) -> Result<(), Error> {
        if !token.groups.contains(&self.reader) {
            return Err(Error::named(
                Refusal::Authority.name(),
                "the process token carries no marker of this loop",
            ));
        }
        if token.user == self.publisher {
            return Err(custody("policy publisher must differ from the caller"));
        }
        Ok(())
    }

    /// Refuse an ancestor in which someone else could put another policy.
    fn fixed(&self, ancestor: Dir) -> Result<Dir, Error> {
        let trusted = [
            self.publisher.clone(),
            Principal::system().map_err(|error| identity(&error))?,
            Principal::administrators().map_err(|error| identity(&error))?,
        ];
        verify_only_trusted_can_replace(ancestor.as_handle(), &trusted)
            .map_err(|error| custody(format!("replaceable policy ancestor: {}", detail(&error))))?;
        Ok(ancestor)
    }

    fn snapshot_bytes(&self, root: &Path, loop_name: &str) -> Result<Vec<u8>, Error> {
        let loops = root
            .parent()
            .ok_or_else(|| custody("loop folder has no parent"))?;
        let class = loops
            .parent()
            .ok_or_else(|| custody("class root is absent"))?;
        let below = loops.strip_prefix(class).map_err(custody)?;
        let open = |parent: &Dir, name: &Path| {
            parent
                .open_dir(name, Access::Traverse)
                .map_err(|error| opened(&error))
        };
        // Each held handle keeps its folder in place until the content is read.
        let class = self
            .fixed(Dir::open_root_with(class, Access::Traverse).map_err(|error| opened(&error))?)?;
        let loops = self.fixed(open(&class, below)?)?;
        let root = self.fixed(open(&loops, Path::new(loop_name))?)?;
        let policy = open(&root, Path::new("policy"))?;
        let rule = AccessPolicy::owner_and_readers(self.publisher.clone(), self.reader.clone())
            .for_subtree();
        verify_exact(policy.as_handle(), &rule)
            .map_err(|error| custody(format!("policy tier: {}", detail(&error))))?;
        let file = policy
            .open_file(Path::new("snapshot.json"), Access::Read)
            .map_err(|error| opened(&error))?;
        verify_exact(file.as_handle(), &rule)
            .map_err(|error| custody(format!("policy snapshot: {}", detail(&error))))?;
        let mut bytes = Vec::new();
        file.take((SNAPSHOT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(custody)?;
        if bytes.len() > SNAPSHOT_BYTES {
            return Err(custody("snapshot exceeds bound"));
        }
        Ok(bytes)
    }

    /// Check custody and content, then refuse the identity: a schema-one snapshot
    /// authenticates its reader by a uid alone, and no loop on this host has one.
    fn read(
        &self,
        root: &Path,
        loop_name: &str,
    ) -> Result<(Authority, PolicySnapshot, Directory), Error> {
        let snapshot = PolicySnapshot::decode(&self.snapshot_bytes(root, loop_name)?)
            .map_err(|error| Error::named(error.0, "republish the current policy snapshot"))?;
        let detail = if snapshot.loop_name != loop_name
            || snapshot.registry.value["root"].as_str() != root.to_str()
        {
            "snapshot names another loop or root"
        } else {
            "snapshot names its loop by uid, which this host does not have"
        };
        Err(Error::named("execute-command-snapshot-identity", detail))
    }
}

/// The loop folder above the profile that an entry sets. The profile only locates
/// the folder; the token and the held rules authenticate it.
fn entered_root(home: Option<&Path>, loop_name: &str) -> Result<PathBuf, Error> {
    home.filter(|home| home.ends_with("private"))
        .and_then(Path::parent)
        .filter(|root| root.file_name().is_some_and(|name| name == loop_name))
        .map(Path::to_path_buf)
        .ok_or_else(|| custody("enter LOOP before using command"))
}

/// Authenticate the caller by its token before any path is read.
pub(super) fn read(loop_name: &str) -> Result<(Authority, PolicySnapshot, Directory), Error> {
    loop_home::validate_name(loop_name).map_err(custody)?;
    require_strength("command", &[Strength::Entry]).map_err(|error| identity(&error))?;
    let marker = Principal::for_role(loop_name, Role::Loop).map_err(|error| identity(&error))?;
    let token = TokenIdentity::current().map_err(|error| identity(&error))?;
    read_marked(loop_name, marker, &token, std::env::home_dir().as_deref())
}

/// What follows the strength check, for a given marker, token and profile. The policy
/// must come from `SYSTEM`; a marked token alone opens nothing.
fn read_marked(
    loop_name: &str,
    marker: Principal,
    token: &TokenIdentity,
    home: Option<&Path>,
) -> Result<(Authority, PolicySnapshot, Directory), Error> {
    let custody = Custody {
        publisher: Principal::system().map_err(|error| identity(&error))?,
        reader: marker,
    };
    custody.admit(token)?;
    custody.read(&entered_root(home, loop_name)?, loop_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::BorrowedHandle;

    use execute_command::snapshot::Source;
    use superloop_cli_common::platform::access::{
        AccessEntry, Reach, Rights, create_dir_with, create_new_with, grant,
    };

    const LOOP: &str = "fixture";

    /// A policy tree that the test account publishes. The reader is derived: the
    /// test process does not carry it, and no ancestor check trusts it.
    struct Fixture {
        temporary: tempfile::TempDir,
        custody: Custody,
    }

    impl Fixture {
        fn new() -> Self {
            let custody = Custody {
                publisher: Principal::current().expect("test account"),
                reader: Principal::for_role(LOOP, Role::Workers).expect("reader"),
            };
            let temporary = tempfile::tempdir().expect("fixture root");
            let parent = Dir::open_root(&temporary.path().canonicalize().expect("resolved root"))
                .expect("held root");
            let private = AccessPolicy::owner_only(custody.publisher.clone());
            let class = create_dir_with(&parent, "class".as_ref(), &private).expect("class root");
            let loops = create_dir_with(&class, "loops".as_ref(), &private).expect("loops");
            create_dir_with(&loops, LOOP.as_ref(), &private).expect("loop folder");
            Self { temporary, custody }
        }

        fn root(&self) -> PathBuf {
            self.temporary
                .path()
                .canonicalize()
                .expect("resolved root")
                .join("class")
                .join("loops")
                .join(LOOP)
                .components()
                .collect()
        }

        fn rule(&self) -> AccessPolicy {
            AccessPolicy::owner_and_readers(
                self.custody.publisher.clone(),
                self.custody.reader.clone(),
            )
            .for_subtree()
        }

        fn publish(&self, tier: &AccessPolicy, file: &AccessPolicy, bytes: &[u8]) {
            let root = Dir::open_root(&self.root()).expect("held loop folder");
            let policy = create_dir_with(&root, "policy".as_ref(), tier).expect("policy tier");
            create_new_with(&policy, "snapshot.json".as_ref(), file)
                .expect("snapshot file")
                .write_all(bytes)
                .expect("snapshot bytes");
        }

        /// Add the right to change and delete one object to what its rule grants.
        fn let_reader_change(&self, object: BorrowedHandle<'_>) {
            let entry = AccessEntry {
                principal: self.custody.reader.clone(),
                rights: Rights::Modify,
                reach: Reach::Object,
            };
            drop(grant(object, entry).expect("reader's added right"));
        }

        fn snapshot(&self, loop_name: &str) -> Vec<u8> {
            let source = |value| Source::new("fixture".into(), value).expect("source");
            serde_json::to_vec(&PolicySnapshot {
                schema: 1,
                loop_name: loop_name.into(),
                loop_uid: 41001,
                written_at: "1".into(),
                door: true,
                registry: source(json!({"root":self.root(),"floor":"audit"})),
                modes: source(json!({"ledger":{"loop_settings":[],"classes":[]},"effective":{}})),
                learned: source(json!({"groups":{}})),
                rubric: source(json!({"agent":null})),
            })
            .expect("snapshot JSON")
        }

        fn refusal(&self) -> Error {
            match self.custody.read(&self.root(), LOOP) {
                Ok(_) => panic!("no snapshot authenticates a loop on this host"),
                Err(error) => error,
            }
        }
    }

    fn assert_custody(error: &Error, part: &str) {
        assert_eq!(error.rule, "execute-command-snapshot-custody", "{error:?}");
        assert!(error.detail.contains(part), "{error:?}");
    }

    /// Sound custody is read to its end, and only the uid is refused.
    /// ´claim:command:windows-sound-policy-custody-is-refused-only-for-its-identity´
    /// ´test:unit:windows-policy-custody-reaches-the-uid-refusal´
    #[test]
    fn windows_policy_custody_reaches_the_uid_refusal() {
        for (loop_name, part) in [(LOOP, "by uid"), ("another", "another loop")] {
            let fixture = Fixture::new();
            fixture.publish(
                &fixture.rule(),
                &fixture.rule(),
                &fixture.snapshot(loop_name),
            );
            let error = fixture.refusal();
            assert_eq!(error.rule, "execute-command-snapshot-identity", "{error:?}");
            assert!(error.detail.contains(part), "{error:?}");
        }
    }

    /// ´claim:command:windows-missing-policy-snapshot-refuses-as-absent´
    /// ´test:unit:windows-policy-absence-has-its-own-refusal´
    #[test]
    fn windows_policy_absence_has_its_own_refusal() {
        assert_eq!(
            Fixture::new().refusal().rule,
            "execute-command-snapshot-absent"
        );
    }

    /// A tier that nobody else reads, and a snapshot that another principal reads,
    /// differ from the published rule.
    /// ´claim:command:windows-policy-tier-and-snapshot-under-another-access-rule-refuse´
    /// ´test:unit:windows-policy-refuses-another-access-rule´
    #[test]
    fn windows_policy_refuses_another_access_rule() {
        let private = |fixture: &Fixture| {
            AccessPolicy::owner_only(fixture.custody.publisher.clone()).for_subtree()
        };
        let other_reader = |fixture: &Fixture| {
            AccessPolicy::owner_and_readers(
                fixture.custody.publisher.clone(),
                Principal::system().expect("system"),
            )
            .for_subtree()
        };
        let fixture = Fixture::new();
        fixture.publish(&private(&fixture), &fixture.rule(), b"{}");
        assert_custody(&fixture.refusal(), "policy tier");
        let fixture = Fixture::new();
        fixture.publish(&fixture.rule(), &other_reader(&fixture), b"{}");
        assert_custody(&fixture.refusal(), "policy snapshot");
    }

    /// The loop could replace its policy through any of the three objects.
    /// ´claim:command:windows-policy-refuses-a-reader-with-modify-right-on-its-path´
    /// ´test:unit:windows-policy-refuses-a-reader-that-can-change-it´
    #[test]
    fn windows_policy_refuses_a_reader_that_can_change_it() {
        for (part, below) in [
            ("replaceable policy ancestor", LOOP),
            ("policy tier", "fixture/policy"),
            ("policy snapshot", "fixture/policy/snapshot.json"),
        ] {
            let fixture = Fixture::new();
            fixture.publish(&fixture.rule(), &fixture.rule(), &fixture.snapshot(LOOP));
            assert_eq!(fixture.refusal().rule, "execute-command-snapshot-identity");
            let root = fixture.root();
            let loops = Dir::open_root(root.parent().expect("loops")).expect("held loops");
            let below = Path::new(below);
            if below.extension().is_some() {
                let file = loops.open_file(below, Access::Manage);
                fixture.let_reader_change(file.expect("managed snapshot").as_handle());
            } else {
                let folder = loops.open_dir(below, Access::Manage);
                fixture.let_reader_change(folder.expect("managed folder").as_handle());
            }
            let error = fixture.refusal();
            assert_custody(&error, part);
            assert!(error.detail.contains("modify"), "{error:?}");
        }
    }

    /// Another publisher is expected than the one that owns the folders.
    /// ´claim:command:windows-policy-refuses-an-ancestor-its-publisher-does-not-own´
    /// ´test:unit:windows-policy-refuses-an-ancestor-of-another-owner´
    #[test]
    fn windows_policy_refuses_an_ancestor_of_another_owner() {
        let mut fixture = Fixture::new();
        fixture.publish(&fixture.rule(), &fixture.rule(), &fixture.snapshot(LOOP));
        fixture.custody.publisher = Principal::system().expect("system");
        assert_custody(&fixture.refusal(), "replaceable policy ancestor");
    }

    /// ´claim:command:windows-policy-snapshot-beyond-its-bound-refuses´
    /// ´test:unit:windows-policy-refuses-an-oversized-snapshot´
    #[test]
    fn windows_policy_refuses_an_oversized_snapshot() {
        let fixture = Fixture::new();
        fixture.publish(
            &fixture.rule(),
            &fixture.rule(),
            &vec![b' '; SNAPSHOT_BYTES + 1],
        );
        assert_custody(&fixture.refusal(), "snapshot exceeds bound");
    }

    /// A link as policy folder is refused although its target has sound custody.
    /// ´claim:command:windows-policy-refuses-a-junction-as-its-tier´
    /// ´test:unit:windows-policy-refuses-a-linked-tier´
    #[test]
    fn windows_policy_refuses_a_linked_tier() {
        let fixture = Fixture::new();
        fixture.publish(&fixture.rule(), &fixture.rule(), &fixture.snapshot(LOOP));
        let policy = fixture.temporary.path().join("class/loops/fixture/policy");
        let target = policy.with_file_name("target");
        std::fs::rename(&policy, &target).expect("moved tier");
        let created = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(policy.components().collect::<PathBuf>())
            .arg(target.components().collect::<PathBuf>())
            .output()
            .expect("junction command");
        assert!(created.status.success(), "{created:?}");
        assert_custody(&fixture.refusal(), "is a link");
    }

    /// ´claim:command:windows-policy-admits-only-a-marked-caller-other-than-its-publisher´
    /// ´test:unit:windows-policy-requires-the-marker-and-another-publisher´
    #[test]
    fn windows_policy_requires_the_marker_and_another_publisher() {
        let custody = Custody {
            publisher: Principal::system().expect("system"),
            reader: Principal::for_role(LOOP, Role::Workers).expect("marker stand-in"),
        };
        let mut token = TokenIdentity::current().expect("test token");
        token.user = Principal::for_role(LOOP, Role::Run("one")).expect("caller stand-in");
        assert_eq!(
            custody.admit(&token).expect_err("no marker").rule,
            "execute-command-persistence-authority"
        );
        token.groups.push(custody.reader.clone());
        custody.admit(&token).expect("marked caller");
        token.user = custody.publisher.clone();
        assert_custody(
            &custody.admit(&token).expect_err("own publisher"),
            "must differ",
        );
    }

    /// ´claim:command:windows-entered-root-requires-the-private-profile-of-the-named-loop´
    /// ´test:unit:windows-entered-profile-must-name-the-loop´
    #[test]
    fn windows_entered_profile_must_name_the_loop() {
        let root = Path::new(r"C:\fixture\loops\key\fixture");
        assert_eq!(
            entered_root(Some(&root.join("private")), LOOP).expect("entered profile"),
            root
        );
        for home in [
            None,
            Some(root.to_path_buf()),
            Some(root.with_file_name("another").join("private")),
        ] {
            assert_custody(
                &entered_root(home.as_deref(), LOOP).expect_err("other profile"),
                "enter LOOP",
            );
        }
    }

    /// An ordinary token is no entry, whether or not the marker of the loop can be named.
    /// ´claim:command:windows-policy-refuses-an-unattested-caller-and-an-invalid-loop-name´
    /// ´test:unit:windows-policy-refuses-an-unattested-caller´
    #[test]
    fn windows_policy_refuses_an_unattested_caller() {
        let refusal = |name| read(name).err().expect("unattested caller");
        assert_eq!(refusal(LOOP).rule, "identity-strength-insufficient");
        assert_custody(&refusal("../fixture"), "");
        for error in [
            IdentityError::EntryNotInForce,
            IdentityError::EntryAbsent {
                command: "command".into(),
                loop_name: LOOP.into(),
            },
        ] {
            assert_eq!(identity(&error).rule, "identity-strength-insufficient");
        }
    }

    /// Behind the strength check the marker is required, and it opens no policy that
    /// the caller's own account could have written. A stand-in shows this on every
    /// host, the marker itself where the platform layer names one.
    /// ´claim:command:windows-command-stays-closed-with-and-without-the-marker-of-the-loop´
    /// ´test:unit:windows-policy-stays-closed-to-a-marked-caller´
    #[test]
    fn windows_policy_stays_closed_to_a_marked_caller() {
        let fixture = Fixture::new();
        fixture.publish(&fixture.rule(), &fixture.rule(), &fixture.snapshot(LOOP));
        let home = fixture.root().join("private");
        let refusal = |marker: &Principal, token: &TokenIdentity, home: Option<&Path>| {
            read_marked(LOOP, marker.clone(), token, home)
                .err()
                .expect("closed command")
        };
        let mut markers = vec![fixture.custody.reader];
        match Principal::for_role(LOOP, Role::Loop) {
            Ok(issued) => markers.push(issued),
            Err(error) => assert_eq!(identity(&error).rule, "host-unsupported"),
        }
        for marker in markers {
            let mut token = TokenIdentity::current().expect("test token");
            assert_eq!(
                refusal(&marker, &token, Some(&home)).rule,
                "execute-command-persistence-authority"
            );
            token.groups.push(marker.clone());
            assert_custody(&refusal(&marker, &token, None), "enter LOOP");
            assert_custody(
                &refusal(&marker, &token, Some(&home)),
                "replaceable policy ancestor",
            );
        }
    }
}
