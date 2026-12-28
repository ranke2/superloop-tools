use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
};
use superloop_cli_common::platform::confine::{
    Confinement, Network, PathGrant, ensure_profile, remove_profile, start_confined,
};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, Strength, profile_name,
};
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, Wait, spawn};

use super::{
    Anchor, CONFIGURATION, HostVerifier, ModePolicy, Object, Owner, OwnerRole, Receiver, Record,
    Scope, View,
};
use crate::allocations::tests::junction;
use crate::anchor::{
    Entry, Kind, MAX_ANCHORS, MAX_MANIFEST, Manifest, Policy, Requirement, Result, Transport,
};

const MANIFEST_ENV: &str = "SUPERLOOP_ANCHOR_TEST_MANIFEST";
const EXPECTED_ENV: &str = "SUPERLOOP_ANCHOR_TEST_EXPECTED";
const PROGRAM_ENV: &str = "SUPERLOOP_ANCHOR_TEST_PROGRAM";
const CONFINED_ENV: &str = "SUPERLOOP_ANCHOR_TEST_CONFINED";
const PRIVATE: Policy = Policy {
    kind: Kind::File,
    owner: Owner::Host,
    mode: ModePolicy::OwnerOnly,
};
const PROGRAM: Policy = Policy {
    mode: ModePolicy::Executable,
    ..PRIVATE
};

fn me() -> Principal {
    Principal::current().expect("own identity")
}

fn owner_only() -> AccessPolicy {
    AccessPolicy::owner_only(me())
}

/// An owner-only directory that is removed with its content.
struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        let name = format!("loop-home-anchor-{label}-{}", std::process::id());
        let parent = Dir::open_root(&std::env::temp_dir()).expect("temporary directory");
        create_dir_with(&parent, OsStr::new(&name), &owner_only()).expect("fixture directory");
        Self(std::env::temp_dir().join(name))
    }

    fn held(&self) -> Dir {
        Dir::open_root(&self.0).expect("held fixture")
    }

    fn file(&self, name: &str, content: &str) -> PathBuf {
        create_new_with(&self.held(), OsStr::new(name), &owner_only())
            .expect("fixture file")
            .write_all(content.as_bytes())
            .expect("fixture content");
        self.0.join(name)
    }

    /// Give another identity rights on a file of the fixture.
    fn open_to(&self, name: &str, rights: Rights) {
        let file = self
            .held()
            .open_file(Path::new(name), Access::Manage)
            .expect("managed file");
        let entry = AccessEntry {
            principal: Principal::for_role("alpha", Role::Workers).expect("worker identity"),
            rights,
            reach: Reach::Object,
        };
        let _mark = grant(file.as_handle(), entry).expect("placed entry");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn host() -> HostVerifier {
    HostVerifier::current()
        .expect("host verifier")
        .for_operation("fixture")
}

/// A handle with exactly the reading rights of an anchored file.
fn reader(path: &Path) -> OwnedHandle {
    Dir::open_root(path.parent().expect("parent"))
        .and_then(|parent| {
            parent.open_file(Path::new(path.file_name().expect("name")), Access::Read)
        })
        .expect("reading handle")
        .into()
}

/// Pin each path under its purpose, in the order of the slots.
fn bundle(pins: &[(&Path, &str, Policy)]) -> (Manifest, Vec<Object>, Vec<Requirement>) {
    let mut manifest = Manifest {
        version: 2,
        transport: Transport::Inherit,
        operation: "fixture".into(),
        loop_name: "alpha".into(),
        records: Vec::new(),
    };
    let (mut objects, mut required) = (Vec::new(), Vec::new());
    for (slot, (path, purpose, policy)) in (0..).zip(pins) {
        let pin = host().pin(path, purpose, slot, *policy).expect("host pin");
        manifest.records.push(pin.record());
        objects.push(pin.into_object());
        required.push(Requirement {
            purpose: (*purpose).into(),
            policy: *policy,
            alias_group: None,
        });
    }
    (manifest, objects, required)
}

fn validate(
    manifest: &Manifest,
    objects: Vec<Object>,
    required: &[Requirement],
) -> Result<Vec<Anchor>> {
    Receiver::current()?.validate(
        manifest,
        objects,
        "fixture",
        "alpha",
        Transport::Inherit,
        required,
    )
}

fn refusal(manifest: &Manifest, objects: Vec<Object>, required: &[Requirement]) -> &'static str {
    validate(manifest, objects, required)
        .expect_err("inadmissible bundle")
        .kind
}

fn sole(path: &Path, purpose: &str, policy: Policy) -> Anchor {
    let (manifest, objects, required) = bundle(&[(path, purpose, policy)]);
    validate(&manifest, objects, &required)
        .expect("valid bundle")
        .remove(0)
}

fn record(purpose: &str, slot: u32) -> Record {
    Record {
        purpose: purpose.into(),
        slot,
        kind: Kind::File,
        volume: "0".repeat(16),
        file_id: format!("{slot:032x}"),
        owner_role: OwnerRole::Owner,
    }
}

/// ´claim:loophome:a-windows-anchor-manifest-has-one-closed-bounded-form´
/// ´test:unit:windows-anchor-manifest-admits-its-own-form-only´
#[test]
fn windows_anchor_manifest_admits_its_own_form_only() {
    let valid = Manifest {
        version: 2,
        transport: Transport::Inherit,
        operation: "fixture".into(),
        loop_name: "alpha".into(),
        records: vec![record("first", 1), record("second", 0)],
    };
    let source = serde_json::to_string(&valid).expect("manifest");
    assert!(source.contains("\"owner_role\":\"owner\""), "{source}");
    Manifest::parse(&source).expect("valid");
    let unix = r#"{"version":1,"transport":"inherit","operation":"fixture","loop_name":"alpha","records":[{"purpose":"first","slot":3,"kind":"file","device":1,"inode":2,"verifier_uid":1000,"owner_uid":1000}]}"#;
    for text in [
        unix.to_owned(),
        unix.replacen("\"version\":1", "\"version\":2", 1),
        source.replacen("\"version\":2", "\"version\":1", 1),
        source.replacen('{', "{\"extra\":1,", 1),
        source.replacen("\"owner_role\":\"owner\"", "\"owner_role\":\"loop\"", 1),
        " ".repeat(MAX_MANIFEST + 1),
    ] {
        assert_eq!(
            Manifest::parse(&text).expect_err("malformed").kind,
            "anchor-declaration",
            "{text:.200}"
        );
    }
    for records in [
        vec![record("first", 0), record("first", 1)],
        vec![record("first", 0), record("second", 0)],
        vec![record("first", 0), record("second", 2)],
        (0..=u32::try_from(MAX_ANCHORS).expect("small bound"))
            .map(|slot| record(&format!("purpose-{slot}"), slot))
            .collect(),
    ] {
        let changed = Manifest {
            records,
            ..valid.clone()
        };
        assert_eq!(
            changed.check().expect_err("bad shape").kind,
            "anchor-declaration"
        );
    }
    let error = Manifest::parse(&source.replacen("\"inherit\"", "\"rights\"", 1))
        .expect_err("socket transport");
    assert_eq!(error.kind, "anchor-transport");
}

/// ´claim:loophome:a-windows-anchor-bundle-admits-only-the-pinned-objects-in-slot-order´
/// ´test:unit:windows-anchor-bundle-refuses-missing-extra-swapped-and-replaced-objects´
#[test]
fn windows_anchor_bundle_refuses_missing_extra_swapped_and_replaced_objects() {
    let fixture = Fixture::new("bundle");
    let first = fixture.file("first", "first");
    let second = fixture.file("second", "second");
    let (manifest, objects, required) =
        bundle(&[(&first, "first", PRIVATE), (&second, "second", PRIVATE)]);
    let anchors = validate(&manifest, objects, &required).expect("both objects");
    assert_eq!(anchors.len(), 2);
    let (relayed, object) = anchors[1].relay(7).expect("relay");
    assert_eq!((relayed.slot, relayed.purpose.as_str()), (7, "second"));
    let mut content = String::new();
    File::from(object.into_handle().expect("handle"))
        .read_to_string(&mut content)
        .expect("relayed content");
    assert_eq!(content, "second");

    let passed = |paths: &[&Path]| {
        paths
            .iter()
            .map(|path| Object::from(reader(path)))
            .collect::<Vec<_>>()
    };
    validate(&manifest, passed(&[&first, &second]), &required).expect("passed handles");
    for (paths, kind) in [
        (&[&*first][..], "anchor-missing"),
        (&[&*first, &*second, &*second], "anchor-transport"),
        (&[&*second, &*first], "anchor-identity"),
    ] {
        assert_eq!(refusal(&manifest, passed(paths), &required), kind);
    }

    let mut changed = manifest.clone();
    changed.operation = "other".into();
    assert_eq!(
        refusal(&changed, passed(&[&first, &second]), &required),
        "anchor-declaration"
    );
    let mut changed = manifest.clone();
    changed.records[0].owner_role = OwnerRole::System;
    assert_eq!(
        refusal(&changed, passed(&[&first, &second]), &required),
        "anchor-owner"
    );
    let mut twice = required.clone();
    twice[1].purpose = "first".into();
    assert_eq!(
        refusal(&manifest, passed(&[&first, &second]), &twice),
        "anchor-declaration"
    );

    fs::rename(&first, fixture.0.join("old")).expect("move the pinned file");
    fixture.file("first", "first");
    assert_eq!(
        refusal(&manifest, passed(&[&first, &second]), &required),
        "anchor-identity"
    );
    anchors[0].revalidate().expect("the held file is unchanged");
}

/// ´claim:loophome:one-windows-object-serves-two-purposes-only-within-an-alias-group´
/// ´test:unit:windows-anchor-aliases-need-a-common-group´
#[test]
fn windows_anchor_aliases_need_a_common_group() {
    let fixture = Fixture::new("alias");
    let path = fixture.file("file", "content");
    let pins = [(&*path, "input", PRIVATE), (&*path, "alias", PRIVATE)];
    let (manifest, objects, mut required) = bundle(&pins);
    assert_eq!(refusal(&manifest, objects, &required), "anchor-declaration");
    required[0].alias_group = Some("same-input".into());
    let (manifest, objects, _) = bundle(&pins);
    assert_eq!(refusal(&manifest, objects, &required), "anchor-declaration");
    required[1].alias_group = Some("same-input".into());
    let (manifest, objects, _) = bundle(&pins);
    validate(&manifest, objects, &required).expect("authorized aliases");
}

/// A handle's content rights must be exactly those of its policy.
///
/// ´claim:loophome:a-windows-anchor-file-handle-has-exactly-the-content-rights-of-its-policy´
/// ´test:unit:windows-anchor-refuses-handles-with-other-content-rights´
#[test]
fn windows_anchor_refuses_handles_with_other_content_rights() {
    let fixture = Fixture::new("rights");
    let path = fixture.file("file", "content");
    let held = fixture.held();
    let name = Path::new("file");
    let opened = |access| OwnedHandle::from(held.open_file(name, access).expect("file handle"));
    let (manifest, _, required) = bundle(&[(&path, "input", PRIVATE)]);
    let appending = OpenOptions::new()
        .read(true)
        .append(true)
        .open(&path)
        .expect("appending handle");
    for handle in [
        opened(Access::Write),
        opened(Access::Traverse),
        appending.into(),
        held.as_handle().try_clone_to_owned().expect("directory"),
    ] {
        assert_eq!(
            refusal(&manifest, vec![Object::from(handle)], &required),
            "anchor-kind"
        );
    }
    assert_eq!(fs::read(&path).expect("content"), b"content");

    let host = host();
    for (access, expected) in [
        (Access::Read, None),
        (Access::Write, Some(("anchor-kind", "anchor-mode"))),
        (Access::Traverse, Some(("anchor-kind", "anchor-kind"))),
    ] {
        let file = opened(access);
        let private = host.retain_private_file(&file, "input", 0);
        let readonly = host.retain_readonly_file(&file, "input", 0);
        assert_eq!(
            private
                .err()
                .zip(readonly.err())
                .map(|(a, b)| (a.kind, b.kind)),
            expected,
            "{access:?}"
        );
    }
}

/// The transfer check alone would let this handle pass.
///
/// ´claim:loophome:a-passed-windows-anchor-file-is-refused-for-the-right-to-change-its-rule´
/// ´test:unit:windows-anchor-refuses-a-reading-handle-with-the-right-to-change-the-rule´
#[test]
fn windows_anchor_refuses_a_reading_handle_with_the_right_to_change_the_rule() {
    const READ_AND_CHANGE_RULE: u32 = 0x8004_0000;
    let fixture = Fixture::new("rule-right");
    let path = fixture.file("file", "content");
    let (manifest, _, required) = bundle(&[(&path, "input", PRIVATE)]);
    let handle = OpenOptions::new()
        .access_mode(READ_AND_CHANGE_RULE)
        .open(&path)
        .expect("handle with the right to change the rule");
    // An ordinary open adds the right to read extended attributes.
    let ordinary = File::open(&path).expect("ordinary handle");
    for handle in [handle, ordinary] {
        let handle = Object::from(OwnedHandle::from(handle));
        assert_eq!(refusal(&manifest, vec![handle], &required), "anchor-kind");
    }
    let plain = Object::from(reader(&path));
    validate(&manifest, vec![plain], &required).expect("reading rights alone");
}

/// ´claim:loophome:a-held-windows-anchor-refuses-access-entries-beyond-its-policy´
/// ´test:unit:windows-anchor-rules-follow-the-policy´
#[test]
fn windows_anchor_rules_follow_the_policy() {
    let fixture = Fixture::new("rules");
    let path = fixture.file("file", "content");
    let open = Policy {
        mode: ModePolicy::TrustedWriters,
        ..PRIVATE
    };
    let (private, shared) = (sole(&path, "input", PRIVATE), sole(&path, "input", open));
    fixture.open_to("file", Rights::Read);
    assert_eq!(
        private.revalidate().expect_err("foreign reader").kind,
        "anchor-mode"
    );
    shared.revalidate().expect("a reader replaces nothing");
    fixture.open_to("file", Rights::Modify);
    assert_eq!(
        shared.revalidate().expect_err("foreign writer").kind,
        "anchor-mode"
    );
}

/// ´claim:loophome:a-windows-host-pin-refuses-links-replaceable-ancestors-and-other-owners´
/// ´test:unit:windows-anchor-host-walk-refuses-links-writers-and-foreign-owners´
#[test]
fn windows_anchor_host_walk_refuses_links_writers_and_foreign_owners() {
    let fixture = Fixture::new("walk");
    let path = fixture.file("file", "content");
    let kind = |path: &Path, policy| {
        host()
            .pin(path, "input", 0, policy)
            .expect_err("inadmissible pin")
            .kind
    };
    assert_eq!(kind(&fixture.0.join("absent"), PRIVATE), "anchor-missing");
    assert_eq!(kind(&fixture.0, PRIVATE), "anchor-kind");
    assert_eq!(kind(Path::new("file"), PRIVATE), "anchor-escape");
    assert_eq!(
        kind(Path::new(r"\\server\share\file"), PRIVATE),
        "anchor-escape"
    );

    let workers = Principal::for_role("alpha", Role::Workers).expect("worker identity");
    let replaceable = AccessPolicy::drop_box(me(), workers);
    let parent = create_dir_with(&fixture.held(), OsStr::new("open"), &replaceable)
        .expect("replaceable directory");
    drop(create_new_with(&parent, OsStr::new("file"), &owner_only()).expect("private file"));
    assert_eq!(kind(&fixture.0.join(r"open\file"), PRIVATE), "anchor-mode");

    let target = Fixture::new("walk-target");
    target.file("file", "content");
    let link = fixture.0.join("link");
    junction(&link, &target.0);
    assert!(link.join("file").is_file());
    assert_eq!(kind(&link.join("file"), PRIVATE), "anchor-escape");
    assert_eq!(kind(&link, CONFIGURATION), "anchor-escape");
    fs::remove_dir(&link).expect("link removal");

    let owned_by = |owner, policy| Policy { owner, ..policy };
    for (policy, expected) in [
        (
            owned_by(Owner::Loop, PRIVATE),
            "identity-strength-insufficient",
        ),
        (owned_by(Owner::Loop, PROGRAM), "anchor-owner"),
        (owned_by(Owner::SystemFile, CONFIGURATION), "anchor-kind"),
        (owned_by(Owner::SystemFile, PROGRAM), "anchor-owner"),
    ] {
        assert_eq!(kind(&path, policy), expected, "{policy:?}");
    }
    assert_eq!(
        host()
            .pin(&path, "two words", 0, PRIVATE)
            .expect_err("purpose")
            .kind,
        "anchor-declaration"
    );

    let (manifest, objects, mut required) = bundle(&[(&path, "input", PRIVATE)]);
    required[0].policy.owner = Owner::Loop;
    assert_eq!(
        refusal(&manifest, objects, &required),
        "identity-strength-insufficient"
    );
}

/// ´claim:loophome:a-windows-system-file-anchor-refuses-files-the-user-can-replace´
/// ´test:unit:windows-anchor-system-files-exclude-the-user-as-writer´
#[test]
fn windows_anchor_system_files_exclude_the_user_as_writer() {
    let system_file = Policy {
        owner: Owner::SystemFile,
        mode: ModePolicy::TrustedWriters,
        ..PRIVATE
    };
    let windows = PathBuf::from(std::env::var_os("SystemRoot").expect("system root"));
    // Setup places this file below a folder that SYSTEM owns.
    let profiles = windows.parent().expect("system drive").join("Users");
    let file = profiles.join("desktop.ini");
    let pin = host()
        .pin(&file, "input", 0, system_file)
        .expect("system file");
    assert_eq!(pin.record().owner_role, OwnerRole::System);
    let as_users_file = Policy {
        owner: Owner::Host,
        ..system_file
    };
    // The installer identity owns the Windows folder and is not trusted.
    let below_windows = windows.join(r"System32\kernel32.dll");
    for (path, policy, expected) in [
        (&file, as_users_file, "anchor-owner"),
        (&below_windows, system_file, "anchor-mode"),
    ] {
        let error = host()
            .pin(path, "input", 0, policy)
            .expect_err("inadmissible pin");
        assert_eq!(error.kind, expected, "{error}");
    }

    let fixture = Fixture::new("system-file");
    let own = reader(&fixture.file("file", "content"));
    let view = View::current().expect("own view");
    let scope = Scope {
        operation: "fixture",
        purpose: "input",
    };
    view.check_rule(own.as_handle(), as_users_file, scope)
        .expect("the user may replace an own file");
    assert_eq!(
        view.check_rule(own.as_handle(), system_file, scope)
            .expect_err("the user can replace the file")
            .kind,
        "anchor-mode"
    );
}

/// ´claim:loophome:windows-opens-beneath-an-anchor-refuse-escaping-paths-and-links´
/// ´test:unit:windows-anchor-opens-beneath-without-escape´
#[test]
fn windows_anchor_opens_beneath_without_escape() {
    let fixture = Fixture::new("beneath");
    fixture.file("file", "outer");
    let inner = create_dir_with(&fixture.held(), OsStr::new("inner"), &owner_only())
        .expect("inner directory");
    drop(create_new_with(&inner, OsStr::new("file"), &owner_only()).expect("inner file"));
    let anchor = sole(&fixture.0, "directory", CONFIGURATION);
    let open = |path: &str| anchor.open_beneath(Path::new(path), PRIVATE, ModePolicy::OwnerOnly);
    open("file").expect("direct child");
    open(r"inner\file").expect("grandchild");
    for path in [
        "",
        "../file",
        "/file",
        r"\file",
        "inner/../file",
        "./file",
        "inner/./file",
        "inner//file",
        r"C:\file",
        "file:stream",
    ] {
        assert_eq!(
            open(path).expect_err("escape").kind,
            "anchor-escape",
            "{path}"
        );
    }
    assert_eq!(open("absent").expect_err("absent").kind, "anchor-missing");
    assert_eq!(open("inner").expect_err("directory").kind, "anchor-kind");
    junction(&fixture.0.join("link"), &fixture.0.join("inner"));
    assert_eq!(open("link/file").expect_err("link").kind, "anchor-escape");
    fs::remove_dir(fixture.0.join("link")).expect("link removal");
    fixture.open_to("file", Rights::Read);
    assert_eq!(open("file").expect_err("reader").kind, "anchor-mode");

    let named = anchor.directory_path().expect("directory path");
    let same = Dir::open_root(&named).expect("named directory");
    let (record, _) = anchor.relay(0).expect("relay");
    let identity = super::dir::identity(same.as_handle()).expect("identity");
    assert_eq!(
        identity.to_string(),
        format!("{}-{}", record.volume, record.file_id)
    );
    let file = sole(&fixture.file("private", ""), "input", PRIVATE);
    assert_eq!(file.directory_path().expect_err("file").kind, "anchor-kind");
}

/// ´claim:loophome:passed-windows-directories-and-programs-need-exactly-the-rights-of-their-policy´
/// ´test:unit:windows-anchor-admits-passed-directories-and-programs-by-their-rights´
#[test]
fn windows_anchor_admits_passed_directories_and_programs_by_their_rights() {
    let fixture = Fixture::new("passed");
    let path = fixture.file("file", "content");
    let passed = |path: &Path, policy, handle: OwnedHandle| {
        let (manifest, _, required) = bundle(&[(path, "passed", policy)]);
        validate(&manifest, vec![Object::from(handle)], &required)
            .map(|mut anchors| anchors.remove(0))
            .map_err(|error| error.kind)
    };
    for access in [
        Access::Traverse,
        Access::Read,
        Access::Write,
        Access::Manage,
    ] {
        let directory = Dir::open_root_with(&fixture.0, access).expect("directory handle");
        let handle = directory.as_handle().try_clone_to_owned().expect("handle");
        drop(directory);
        let directory = passed(&fixture.0, CONFIGURATION, handle);
        let program = fixture.held().open_file(Path::new("file"), access);
        let program = passed(&path, PROGRAM, program.expect("program handle").into());
        if access == Access::Traverse {
            directory
                .expect("directory")
                .open_beneath(Path::new("file"), PRIVATE, ModePolicy::OwnerOnly)
                .expect("child of the passed directory");
            program.expect("program");
        } else {
            assert_eq!(directory.expect_err("rights"), "anchor-kind", "{access:?}");
            assert_eq!(program.expect_err("rights"), "anchor-kind", "{access:?}");
        }
    }
}

/// ´claim:loophome:an-insufficient-windows-identity-keeps-its-own-refusal-word´
/// ´test:unit:windows-anchor-names-an-insufficient-process-identity´
#[test]
fn windows_anchor_names_an_insufficient_process_identity() {
    let scope = Scope {
        operation: "host",
        purpose: "identity",
    };
    for cause in [
        IdentityError::StrengthInsufficient {
            command: "anchor".into(),
            accepted: vec![Strength::Owner],
            actual: Strength::Container,
        },
        IdentityError::RoleUnavailable("loop"),
        IdentityError::EntryAbsent {
            command: "anchor".into(),
            loop_name: "alpha".into(),
        },
        IdentityError::EntryNotInForce,
    ] {
        let error = scope.identity(&cause);
        assert_eq!(error.kind, "identity-strength-insufficient", "{cause}");
    }
}

/// ´claim:loophome:a-windows-configuration-refuses-a-ledger-others-read-and-a-registry-others-write´
/// ´test:unit:windows-anchor-configuration-reads-registry-and-ledger-by-rule´
#[test]
fn windows_anchor_configuration_reads_registry_and_ledger_by_rule() {
    const REGISTRY: &str = "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }]\n";
    const LEDGER: &str = "[alpha]\nworkers = [\"build-1\"]\n";
    let fixture = Fixture::new("configuration");
    fixture.file("registry.toml", REGISTRY);
    let read = |optional_ledger| {
        let (manifest, objects, _) = bundle(&[(&fixture.0, "configuration", CONFIGURATION)]);
        let entry = Entry {
            operation: "fixture",
            loop_name: "alpha",
            transport: Transport::Inherit,
        };
        Receiver::current()?.configuration(&manifest, &objects, entry, optional_ledger)
    };
    assert_eq!(read(false).expect_err("no ledger").kind, "anchor-missing");
    assert_eq!(read(true).expect("optional ledger").ledger_source, "");
    fixture.file("allocations.toml", LEDGER);
    let configuration = read(false).expect("both files");
    assert_eq!(configuration.ledger_source, LEDGER);
    configuration
        .allocations
        .require("alpha")
        .expect("allocated loop");

    fixture.open_to("registry.toml", Rights::Read);
    read(false).expect("a reader of the registry is harmless");
    fixture.open_to("allocations.toml", Rights::Read);
    assert_eq!(read(true).expect_err("ledger reader").kind, "anchor-mode");
    fixture.open_to("registry.toml", Rights::Modify);
    assert_eq!(read(true).expect_err("registry writer").kind, "anchor-mode");

    fs::remove_file(fixture.0.join("allocations.toml")).expect("remove ledger");
    fs::remove_file(fixture.0.join("registry.toml")).expect("remove registry");
    fixture.file("registry.toml", "loops = 1");
    let error = read(true).expect_err("malformed registry");
    assert_eq!(error.kind, "anchor-declaration");
    assert!(error.to_string().contains("registry-parse"), "{error}");
    fs::remove_file(fixture.0.join("registry.toml")).expect("remove registry");
    assert_eq!(read(true).expect_err("no registry").kind, "anchor-missing");

    let other = sole(&fixture.0, "directory", CONFIGURATION);
    assert_eq!(
        other
            .read_configuration(true)
            .expect_err("other purpose")
            .kind,
        "anchor-declaration"
    );
}

/// A record that runs one test of this program with extra environment entries.
fn child(program: PathBuf, test: &str, stdin: Stream, extra: &[(&str, &str)]) -> StartRecord {
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    let mut environment: Vec<(OsString, OsString)> = extra
        .iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    for kept in ["PATH", "SystemRoot", "TEMP"] {
        if let Some(value) = std::env::var_os(kept) {
            environment.push((kept.into(), value));
        }
    }
    StartRecord {
        program,
        arguments: vec![format!("{module}::{test}").into(), "--exact".into()],
        environment,
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin,
        stdout: Stream::Null,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    }
}

const PATIENCE: Option<Duration> = Some(Duration::from_secs(30));

/// The child receives the object as its standard input, whose handle needs no number.
///
/// ´claim:loophome:a-windows-child-validates-its-inherited-object-against-the-manifest´
/// ´test:unit:windows-anchor-passes-to-a-child-by-inheritance´
#[test]
fn windows_anchor_passes_to_a_child_by_inheritance() {
    if let Ok(source) = std::env::var(MANIFEST_ENV) {
        let manifest = Manifest::parse(&source).expect("passed manifest");
        let received = std::io::stdin()
            .as_handle()
            .try_clone_to_owned()
            .expect("inherited object");
        let required = [Requirement {
            purpose: "input".into(),
            policy: PRIVATE,
            alias_group: None,
        }];
        let outcome = validate(&manifest, vec![Object::from(received)], &required);
        let observed = outcome.map_or_else(
            |error| error.kind.to_owned(),
            |mut anchors| {
                let (_, object) = anchors.remove(0).relay(0).expect("relay");
                let mut content = String::new();
                File::from(object.into_handle().expect("handle"))
                    .read_to_string(&mut content)
                    .expect("inherited content");
                content
            },
        );
        assert_eq!(observed, std::env::var(EXPECTED_ENV).expect("expectation"));
        return;
    }
    let fixture = Fixture::new("child");
    let path = fixture.file("file", "content");
    let other = fixture.file("other", "content");
    let (manifest, mut objects, _) = bundle(&[(&path, "input", PRIVATE)]);
    let source = serde_json::to_string(&manifest).expect("manifest");
    let pinned = objects.remove(0).into_handle().expect("pinned handle");
    // The last start expects what does not happen, so the child does run the check.
    for (handle, expected, succeeds) in [
        (pinned, "content", true),
        (reader(&other), "anchor-identity", true),
        (reader(&other), "content", false),
    ] {
        let unit = spawn(child(
            std::env::current_exe().expect("test program"),
            "windows_anchor_passes_to_a_child_by_inheritance",
            Stream::Handle(handle),
            &[(MANIFEST_ENV, &source), (EXPECTED_ENV, expected)],
        ))
        .expect("child start");
        let ended = unit.wait(PATIENCE).expect("child end");
        assert!(matches!(ended, Wait::Exited(_)), "{ended:?}");
        assert_eq!(ended == Wait::Exited(0), succeeds, "{expected}");
    }
}

/// ´claim:loophome:a-windows-anchor-starts-only-the-program-object-it-holds´
/// ´test:unit:windows-anchor-starts-the-held-program-only´
#[test]
fn windows_anchor_starts_the_held_program_only() {
    const TEST: &str = "windows_anchor_starts_the_held_program_only";
    if std::env::var_os(PROGRAM_ENV).is_some() {
        return;
    }
    let fixture = Fixture::new("program");
    let image = std::env::current_exe().expect("test program");
    let program = fixture.0.join("program.exe");
    fs::copy(&image, &program).expect("program copy");
    let record = |program: &Path| {
        child(
            program.to_owned(),
            TEST,
            Stream::Null,
            &[(PROGRAM_ENV, "1")],
        )
    };
    let anchor = sole(&program, "program", PROGRAM);
    let kind = |anchor: &Anchor, path: &Path| {
        anchor
            .start(record(path))
            .expect_err("inadmissible start")
            .kind
    };
    let writer = OpenOptions::new()
        .append(true)
        .open(&program)
        .expect("program writer");
    assert_eq!(kind(&anchor, &program), "anchor-io");
    drop(writer);
    let unit = anchor.start(record(&program)).expect("held program");
    assert_eq!(unit.wait(PATIENCE).expect("end"), Wait::Exited(0));
    drop(unit);

    let moved = fixture.0.join("moved.exe");
    fs::rename(&program, &moved).expect("move the held program");
    assert_eq!(kind(&anchor, &program), "anchor-missing");
    fs::copy(&image, &program).expect("other program");
    assert_eq!(kind(&anchor, &program), "anchor-identity");
    let unit = anchor
        .start(record(&moved))
        .expect("program at its new name");
    assert_eq!(unit.wait(PATIENCE).expect("end"), Wait::Exited(0));

    // A junction needs no privilege and stands for any link at the last name.
    let link = fixture.0.join("link.exe");
    junction(&link, &fixture.0);
    assert_eq!(kind(&anchor, &link), "anchor-escape");
    fs::remove_dir(&link).expect("link removal");

    let text = fixture.file("text.exe", "no program");
    assert_eq!(kind(&sole(&text, "program", PROGRAM), &text), "anchor-exec");
    assert_eq!(kind(&sole(&text, "input", PRIVATE), &text), "anchor-exec");
}

/// ´claim:loophome:a-windows-anchor-start-refuses-a-symbolic-link-to-its-program´
/// ´test:unit:windows-anchor-refuses-a-symbolic-link-to-the-held-program´
#[test]
fn windows_anchor_refuses_a_symbolic_link_to_the_held_program() {
    let fixture = Fixture::new("program-link");
    let program = fixture.0.join("program.exe");
    fs::copy(std::env::current_exe().expect("test program"), &program).expect("program copy");
    let link = fixture.0.join("link.exe");
    if let Err(error) = std::os::windows::fs::symlink_file(&program, &link) {
        std::io::stderr()
            .write_all(
                format!(
                    "SKIP windows_anchor_refuses_a_symbolic_link_to_the_held_program: {error}\n"
                )
                .as_bytes(),
            )
            .expect("named skip is printed");
        return;
    }
    let started = sole(&program, "program", PROGRAM).start(child(
        link,
        "windows_anchor_starts_the_held_program_only",
        Stream::Null,
        &[(PROGRAM_ENV, "1")],
    ));
    assert_eq!(started.expect_err("link").kind, "anchor-escape");
}

/// ´claim:loophome:a-confined-windows-process-is-no-host-verifier´
/// ´test:unit:windows-anchor-host-verifier-refuses-a-confined-process´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_anchor_host_verifier_refuses_a_confined_process() {
    if std::env::var_os(CONFINED_ENV).is_some() {
        let error = HostVerifier::current().expect_err("confined process");
        assert_eq!(error.kind, "identity-strength-insufficient");
        return;
    }
    let fixture = Fixture::new("confined");
    let program = fixture.0.join("program.exe");
    fs::copy(std::env::current_exe().expect("test program"), &program).expect("program copy");
    let record = || {
        let mut record = child(
            program.clone(),
            "windows_anchor_host_verifier_refuses_a_confined_process",
            Stream::Null,
            &[(CONFINED_ENV, "1")],
        );
        record.arguments.push("--include-ignored".into());
        // The container cannot enter the user's temporary directory.
        record.directory = PathBuf::from(std::env::var_os("SystemRoot").expect("system root"));
        record
    };
    // Without the container the expectation fails, so the child does run the check.
    let open = spawn(record()).expect("open start");
    let ended = open.wait(PATIENCE).expect("end");
    assert!(
        matches!(ended, Wait::Exited(code) if code != 0),
        "{ended:?}"
    );
    drop(open);

    let profile = profile_name("alpha", Role::Run("anchor-host")).expect("profile name");
    ensure_profile(&profile).expect("profile");
    let confinement = Confinement {
        profile: profile.clone(),
        network: Network::None,
        grants: vec![PathGrant {
            path: program.clone(),
            rights: Rights::Read,
            reach: Reach::Object,
        }],
    };
    let outcome = start_confined(record(), &confinement).map(|started| {
        let ended = started.unit.wait(PATIENCE);
        (ended, started.end())
    });
    remove_profile(&profile).expect("profile removal");
    let (ended, withdrawn) = outcome.expect("confined start");
    withdrawn.expect("withdrawn grant");
    assert_eq!(ended.expect("end"), Wait::Exited(0));
}
