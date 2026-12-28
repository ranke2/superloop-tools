//! Windows registry, root and role tests.
//!
//! A junction carries every proof that a link is refused, because it needs no privilege.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use loop_home::registry::Boundary;
use superloop_cli_common::platform::access::{
    AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity, owner_and_host};

use super::super::{
    CallerRole, ReadPhase, Registry, RegistryEntry, RegistryError, load_registry, parse_registry,
    resolve_role,
};
use super::{
    HostRefusal, effective_uid, is_beneath, load_registry_with_estate_loop,
    load_registry_with_estate_uid, load_with_listing_hook, local_path, may_be_beneath,
    open_directory_no_follow, open_public_root, open_state_root, open_state_root_for_review,
    verify_ancestors,
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ALPHA: &str = "LOOP_NAME=alpha\nLOOP_CWD=C:\\work\\alpha\n";
const BETA: &str = "LOOP_NAME=beta\nLOOP_CWD=C:\\work\\beta\n";

/// Make a junction from `link` to the directory `target`.
pub fn junction(link: &Path, target: &Path) {
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
}

/// A directory below the temporary directory that is removed with its content.
pub struct Fixture(PathBuf);

impl Fixture {
    pub fn new(label: &str) -> Self {
        // The canonical form has no link and no short name in it.
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let path = local_path(&base)
            .expect("local temporary directory")
            .join(format!("permission-triage-{label}-{}", std::process::id()));
        std::fs::create_dir(&path).expect("fresh fixture");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    fn directory(&self, name: &str, policy: &AccessPolicy) -> PathBuf {
        make_directory(&self.0, name, policy)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

pub fn make_directory(parent: &Path, name: &str, policy: &AccessPolicy) -> PathBuf {
    let held = Dir::open_root(parent).expect("held parent");
    create_dir_with(&held, OsStr::new(name), policy).expect("directory");
    parent.join(name)
}

pub fn make_file(
    parent: &Path,
    name: &str,
    policy: &AccessPolicy,
    content: &(impl AsRef<[u8]> + ?Sized),
) {
    let held = Dir::open_root(parent).expect("held parent");
    create_new_with(&held, OsStr::new(name), policy)
        .expect("file")
        .write_all(content.as_ref())
        .expect("content");
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// The owner's rule plus one reader, which no private object may carry.
pub fn readable() -> AccessPolicy {
    AccessPolicy::owner_and_readers(
        Principal::current().expect("own identity"),
        run("reader", "one"),
    )
}

fn run(loop_name: &str, worker: &str) -> Principal {
    Principal::for_role(loop_name, Role::Run(worker)).expect("run marker")
}

fn load(path: &Path) -> Result<Registry, RegistryError> {
    load_registry(Some(path.as_os_str().to_owned())).map(|registry| registry.expect("configured"))
}

fn load_estate(path: &Path, declared: &str) -> Result<Registry, RegistryError> {
    load_registry_with_estate_loop(
        Some(path.as_os_str().to_owned()),
        Some(OsString::from(declared)),
    )
    .map(|registry| registry.expect("configured"))
}

fn names(registry: &Registry) -> Vec<&str> {
    registry.entries().iter().map(RegistryEntry::name).collect()
}

fn parse(rows: &[&str]) -> Registry {
    let mut listing = String::new();
    let mut texts = std::collections::BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        let name = format!("{index}.env");
        listing.push_str(&name);
        listing.push('\n');
        texts.insert(name, row.as_bytes().to_vec());
    }
    parse_registry(listing.as_bytes(), &texts)
}

fn with_workers(row: &str, workers: &str) -> String {
    format!(
        "{row}LOOP_WORKERS={workers}\nLOOP_ALLOCATIONS_SHA256={DIGEST}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-01T00:00:00.000000000Z\n"
    )
}

/// A token of the test's own account with the given markers.
fn token(container: Option<Principal>, groups: &[Principal]) -> TokenIdentity {
    TokenIdentity {
        user: Principal::current().expect("own identity"),
        container,
        groups: groups.to_vec(),
    }
}

/// ´test:unit:windows-registry-loads-the-exact-private-form´
#[test]
fn windows_registry_loads_the_exact_private_form() {
    let fixture = Fixture::new("private");
    let registry = fixture.directory("loops", &private());
    make_file(&registry, "alpha.env", &private(), ALPHA);
    make_file(&registry, "notes.txt", &readable(), "ignored");
    let loaded = load(&registry).expect("private registry");
    assert_eq!(names(&loaded), ["alpha"]);
    assert!(matches!(load_registry(None), Ok(None)));

    make_file(&registry, "beta.env", &readable(), BETA);
    let refusal = load(&registry).expect_err("readable row");
    assert!(
        matches!(&refusal, RegistryError::Host(HostRefusal::AccessRule { path, .. }) if path.ends_with("beta.env")),
        "{refusal}"
    );
}

/// ´test:unit:windows-registry-refuses-a-shared-directory-without-a-declared-loop´
#[test]
fn windows_registry_refuses_a_shared_directory_without_a_declared_loop() {
    let fixture = Fixture::new("undeclared");
    let registry = fixture.directory("loops", &readable());
    make_file(&registry, "alpha.env", &readable(), ALPHA);
    assert!(matches!(
        load(&registry),
        Err(RegistryError::Host(HostRefusal::UndeclaredEstateLoop(_)))
    ));
}

/// ´test:unit:windows-estate-registry-needs-its-loop-and-trusted-replacers´
#[test]
fn windows_estate_registry_needs_its_loop_and_trusted_replacers() {
    let fixture = Fixture::new("estate");
    let registry = fixture.directory("loops", &readable());
    make_file(&registry, "alpha.env", &readable(), ALPHA);
    assert_eq!(
        names(&load_estate(&registry, "alpha").expect("estate registry")),
        ["alpha"]
    );
    assert!(matches!(
        load_estate(&registry, "beta"),
        Err(RegistryError::Host(HostRefusal::EstateLoopMismatch {
            matches: 0,
            ..
        }))
    ));
    for invalid in ["", "a:b", "nul"] {
        assert!(
            matches!(
                load_estate(&registry, invalid),
                Err(RegistryError::Host(HostRefusal::InvalidEstateLoop))
            ),
            "{invalid:?}"
        );
    }

    let row = Dir::open_root(&registry)
        .expect("held registry")
        .open_file(Path::new("alpha.env"), Access::Manage)
        .expect("row");
    let entry = AccessEntry {
        principal: run("reader", "two"),
        rights: Rights::Full,
        reach: Reach::Object,
    };
    let _granted = grant(row.as_handle(), entry).expect("foreign replacer");
    let refusal = load_estate(&registry, "alpha").expect_err("foreign replacer");
    assert!(
        refusal.to_string().contains("untrusted-replacer"),
        "{refusal}"
    );
}

/// ´test:unit:windows-estate-registry-refuses-a-replaceable-ancestor´
#[test]
fn windows_estate_registry_refuses_a_replaceable_ancestor() {
    let fixture = Fixture::new("ancestor");
    let parent = fixture.directory("parent", &readable());
    let registry = make_directory(&parent, "loops", &readable());
    make_file(&registry, "alpha.env", &readable(), ALPHA);
    load_estate(&registry, "alpha").expect("trusted ancestors");
    let held = Dir::open_root_with(&parent, Access::Manage).expect("held parent");
    let entry = AccessEntry {
        principal: run("reader", "two"),
        rights: Rights::Full,
        reach: Reach::Object,
    };
    let _granted = grant(held.as_handle(), entry).expect("foreign replacer");
    drop(held);
    assert!(matches!(
        load_estate(&registry, "alpha"),
        Err(RegistryError::Host(HostRefusal::AccessRule { path, .. })) if path == parent
    ));
}

/// ´test:unit:windows-estate-ancestors-are-judged-up-to-the-drive-root´
#[test]
fn windows_estate_ancestors_are_judged_up_to_the_drive_root() {
    let fixture = Fixture::new("drive-root");
    let registry = fixture.directory("loops", &readable());
    let trusted = owner_and_host().expect("trusted identities");
    let root = registry.ancestors().last().expect("drive root");
    // The control: the ordinary root passes, with the installer as the one further owner.
    verify_ancestors(&registry, &trusted).expect("trusted up to the drive root");

    // The strangers own nothing on the way, so the owner of the first directory is refused.
    let strangers = ["one", "two", "three"].map(|name| run("stranger", name));
    assert!(matches!(
        verify_ancestors(&registry, &strangers),
        Err(RegistryError::Host(HostRefusal::AccessRule { path, .. })) if path == fixture.path()
    ));
    let first = root.join("loops");
    let refusal = verify_ancestors(&first, &strangers).expect_err("untrusted drive root");
    assert!(
        matches!(&refusal, RegistryError::Host(HostRefusal::AccessRule { path, .. }) if path == root),
        "{refusal}"
    );
}

/// ´test:unit:windows-registry-refuses-uid-keys-by-name´
#[test]
fn windows_registry_refuses_uid_keys_by_name() {
    let fixture = Fixture::new("uid-keys");
    for (name, key) in [("one", "LOOP_UID"), ("two", "LOOP_WORKER_UIDS")] {
        let registry = fixture.directory(name, &private());
        make_file(
            &registry,
            "alpha.env",
            &private(),
            &format!("{ALPHA}{key}=3000\n"),
        );
        assert_eq!(
            load(&registry).expect_err("uid key").to_string(),
            format!("host-unsupported: {key} requires numeric user identities")
        );
    }
    let refusal =
        load_registry_with_estate_uid(None, Some(OsString::from("3000"))).expect_err("estate uid");
    assert_eq!(
        refusal.to_string(),
        "host-unsupported: PERMISSION_TRIAGE_ESTATE_UID requires numeric user identities"
    );
}

/// ´test:unit:windows-registry-reads-the-pointed-generation-alone´
#[test]
fn windows_registry_reads_the_pointed_generation_alone() {
    let fixture = Fixture::new("generation");
    let registry = fixture.directory("loops", &private());
    make_file(&registry, "alpha.env", &private(), ALPHA);
    let generations = make_directory(&registry, "generations", &private());
    let first = make_directory(&generations, "one", &private());
    make_file(&first, "beta.env", &private(), BETA);
    assert_eq!(names(&load(&registry).expect("flat form")), ["alpha"]);

    make_file(&registry, "generation", &private(), "one\n");
    assert_eq!(names(&load(&registry).expect("generation")), ["beta"]);

    std::fs::write(registry.join("generation"), "two\n").expect("pointer");
    assert!(matches!(
        load(&registry),
        Err(RegistryError::Host(HostRefusal::GenerationAbsent(path))) if path.ends_with("two")
    ));
    for pointer in ["one", "", "..\n", "a\\b\n", "a:b\n", "nul\n", "one\ntwo\n"] {
        std::fs::write(registry.join("generation"), pointer).expect("pointer");
        assert!(
            matches!(
                load(&registry),
                Err(RegistryError::Host(HostRefusal::PointerForm(_)))
            ),
            "{pointer:?}"
        );
    }
}

/// ´test:unit:windows-registry-rereads-when-the-generation-changes´
#[test]
fn windows_registry_rereads_when_the_generation_changes() {
    let fixture = Fixture::new("change");
    let registry = fixture.directory("loops", &private());
    let generations = make_directory(&registry, "generations", &private());
    for (name, row) in [("one", ALPHA), ("two", BETA)] {
        let rows = make_directory(&generations, name, &private());
        make_file(&rows, "row.env", &private(), row);
    }
    make_file(&registry, "generation", &private(), "one\n");
    let pointer = registry.join("generation");

    let mut changed = false;
    let loaded = load_with_listing_hook(&registry, None, &mut |phase| {
        if matches!(phase, ReadPhase::AfterListing) && !changed {
            changed = true;
            std::fs::write(&pointer, "two\n").expect("pointer");
        }
    })
    .expect("second attempt");
    assert_eq!(names(&loaded), ["beta"]);

    let mut attempts = 0;
    let refusal = load_with_listing_hook(&registry, None, &mut |phase| {
        if matches!(phase, ReadPhase::BeforeListing) {
            attempts += 1;
            let next = if attempts % 2 == 1 { "one\n" } else { "two\n" };
            std::fs::write(&pointer, next).expect("pointer");
        }
    })
    .expect_err("changing generation");
    assert!(matches!(refusal, RegistryError::GenerationChanged));
    assert_eq!(attempts, 3);
}

/// ´test:unit:windows-registry-refuses-rows-of-one-loop-name´
#[test]
fn windows_registry_refuses_rows_of_one_loop_name() {
    let fixture = Fixture::new("duplicate");
    let registry = fixture.directory("loops", &private());
    make_file(&registry, "a.env", &private(), ALPHA);
    make_file(
        &registry,
        "b.env",
        &private(),
        &ALPHA.replace("NAME=alpha", "NAME=Alpha"),
    );
    // An incomplete generation is read again and ends as a changed one.
    assert!(matches!(
        load(&registry),
        Err(RegistryError::GenerationChanged)
    ));
}

/// ´test:unit:windows-registry-refuses-a-link-in-every-component´
#[test]
fn windows_registry_refuses_a_link_in_every_component() {
    let fixture = Fixture::new("links");
    let parent = fixture.directory("parent", &private());
    let registry = make_directory(&parent, "loops", &private());
    make_file(&registry, "alpha.env", &private(), ALPHA);
    load(&registry).expect("plain path");

    let last = fixture.path().join("last");
    junction(&last, &registry);
    let middle = fixture.path().join("middle");
    junction(&middle, &parent);
    for path in [last, middle.join("loops")] {
        assert!(
            matches!(
                load(&path),
                Err(RegistryError::Host(HostRefusal::Object { .. }))
            ),
            "{}",
            path.display()
        );
        for refusal in [
            open_state_root(&path),
            open_state_root_for_review(&path),
            open_public_root(&path, effective_uid().expect("own token")),
            open_directory_no_follow(&path),
        ] {
            assert!(
                matches!(
                    refusal,
                    Err(RegistryError::Host(HostRefusal::Object { .. }))
                ),
                "{}",
                path.display()
            );
        }
    }

    // A junction in the place of a row carries the proof for file links, which need a right.
    junction(&registry.join("beta.env"), &parent);
    assert!(matches!(
        load(&registry),
        Err(RegistryError::Host(HostRefusal::Object { path, .. })) if path.ends_with("beta.env")
    ));
}

/// ´test:unit:windows-registry-refuses-paths-without-a-local-form´
#[test]
fn windows_registry_refuses_paths_without_a_local_form() {
    assert!(matches!(
        load(Path::new(r"work\loops")),
        Err(RegistryError::PathNotAbsolute(_))
    ));
    for path in [
        r"\\server\share\loops",
        r"\\.\pipe\loops",
        r"C:\work\..\loops",
        r"C:\work\.\loops",
        r"C:\work\loops:stream",
        r"C:\work\nul",
    ] {
        assert!(
            matches!(
                load(Path::new(path)),
                Err(RegistryError::Host(HostRefusal::PathForm(_)))
            ),
            "{path}"
        );
        assert!(
            matches!(
                open_state_root(Path::new(path)),
                Err(RegistryError::Host(HostRefusal::PathForm(_)))
            ),
            "{path}"
        );
    }
}

/// ´test:unit:windows-roots-require-their-access-rule´
#[test]
fn windows_roots_require_their_access_rule() {
    let fixture = Fixture::new("roots");
    let own = fixture.directory("own", &private());
    let shared = fixture.directory("shared", &readable());
    open_state_root(&own).expect("private root");
    open_state_root_for_review(&own).expect("private root for review");
    for refusal in [
        open_state_root(&shared),
        open_state_root_for_review(&shared),
    ] {
        assert!(matches!(
            refusal,
            Err(RegistryError::Host(HostRefusal::AccessRule { .. }))
        ));
    }
    open_public_root(&shared, token(None, &[])).expect("public root");
    let mut foreign = token(None, &[]);
    foreign.user = Principal::system().expect("system identity");
    assert!(matches!(
        open_public_root(&shared, foreign),
        Err(RegistryError::Host(HostRefusal::RunRootOwner(_)))
    ));

    let held = Dir::open_root_with(&shared, Access::Manage).expect("held root");
    let worker = run("alpha", "build-1");
    let entry = AccessEntry {
        principal: worker.clone(),
        rights: Rights::Full,
        reach: Reach::Object,
    };
    let _granted = grant(held.as_handle(), entry).expect("worker entry");
    drop(held);
    assert!(matches!(
        open_public_root(&shared, token(None, &[])),
        Err(RegistryError::Host(HostRefusal::AccessRule { .. }))
    ));
    open_public_root(&shared, token(Some(worker), &[])).expect("own container");

    assert!(matches!(
        open_directory_no_follow(&fixture.path().join("absent")),
        Err(RegistryError::DirectoryMetadata(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
}

/// ´test:unit:windows-registry-rows-name-boundary-and-workers´
#[test]
fn windows_registry_rows_name_boundary_and_workers() {
    let row = with_workers(&format!("{ALPHA}LOOP_BOUNDARY=owner\n"), "build-1,review");
    let registry = parse(&[&row]);
    let [entry] = registry.entries() else {
        panic!("one row expected");
    };
    assert_eq!(entry.boundary().map(Boundary::as_str), Some("owner"));
    assert_eq!(entry.workers(), ["build-1", "review"]);
    for boundary in [Boundary::Lock, Boundary::EntryService] {
        let registry = parse(&[&format!("{ALPHA}LOOP_BOUNDARY={}\n", boundary.as_str())]);
        let [entry] = registry.entries() else {
            panic!("one row expected for {}", boundary.as_str());
        };
        assert_eq!(entry.boundary(), Some(boundary));
    }

    let undigested = format!("{ALPHA}LOOP_WORKERS=build-1\n");
    let uid = format!("{ALPHA}LOOP_UID=3000\n");
    let mut refused = vec![undigested, uid];
    refused.extend(
        ["other", "Lock", "lock ", "lock\nLOOP_BOUNDARY=owner"]
            .map(|boundary| format!("{ALPHA}LOOP_BOUNDARY={boundary}\n")),
    );
    refused.extend(
        ["", "build-1,", "build-1,build-1", "a:b", "nul", "Build"]
            .map(|workers| with_workers(ALPHA, workers)),
    );
    refused.extend(
        [
            r"work\alpha",
            r"\\server\share",
            r"C:\work\..\alpha",
            r"C:\work\alpha:stream",
            "/work/alpha",
        ]
        .map(|cwd| format!("LOOP_NAME=alpha\nLOOP_CWD={cwd}\n")),
    );
    for row in &refused {
        assert!(parse(&[row]).entries().is_empty(), "{row}");
    }
}

fn role(registry: &Registry, identity: TokenIdentity, cwd: &str, transcript: &str) -> CallerRole {
    resolve_role(
        Some(registry),
        identity,
        "session",
        cwd,
        Some(transcript),
        false,
    )
}

/// ´test:unit:windows-role-follows-exactly-one-worker-marker´
#[test]
fn windows_role_follows_exactly_one_worker_marker() {
    let alpha = with_workers(
        &format!("{ALPHA}LOOP_HOME=C:\\homes\\alpha\n"),
        "build-1,review",
    );
    let registry = parse(&[&alpha, BETA]);
    assert_eq!(registry.entries().len(), 2);
    let worker = run("alpha", "build-1");
    let peer = run("alpha", "review");
    let shared = Principal::for_role("alpha", Role::Workers).expect("shared marker");

    // The marker decides, also below the checkout of another loop.
    for identity in [
        token(Some(worker.clone()), &[]),
        token(None, std::slice::from_ref(&worker)),
        token(Some(worker.clone()), std::slice::from_ref(&shared)),
    ] {
        let resolved = role(&registry, identity.clone(), r"C:\work\beta", "t");
        assert!(matches!(&resolved, CallerRole::OrchestratorSubagent(_)));
        let entry = resolved.entry().expect("resolved loop");
        assert_eq!(entry.name(), "alpha");
        assert_eq!(
            entry.worker_run_root(identity),
            Some(PathBuf::from(r"C:\homes\alpha\runs\build-1"))
        );
    }
    let [alpha, _] = registry.entries() else {
        panic!("two rows expected");
    };
    for identity in [
        token(Some(worker), std::slice::from_ref(&peer)),
        token(Some(run("alpha", "other")), &[]),
        token(None, std::slice::from_ref(&shared)),
    ] {
        assert_eq!(alpha.worker_run_root(identity.clone()), None);
        assert_eq!(
            role(&registry, identity, r"C:\work\alpha", "t"),
            CallerRole::Unknown
        );
    }
    assert!(matches!(
        role(&registry, token(None, &[]), r"C:\work\alpha", "t"),
        CallerRole::Orchestrator(_)
    ));
}

/// ´test:unit:windows-role-compares-working-directories-by-their-local-form´
#[test]
fn windows_role_compares_working_directories_by_their_local_form() {
    let registry = parse(&[ALPHA, BETA]);
    for cwd in [
        r"C:\work\alpha",
        r"c:\WORK\Alpha\src",
        "C:/work/alpha/src",
        r"\\?\C:\work\alpha",
        r"C:\work\.\alpha",
    ] {
        let resolved = role(&registry, token(None, &[]), cwd, "t");
        assert_eq!(resolved.loop_name(), Some("alpha"), "{cwd}");
    }
    for cwd in [
        r"C:\work\alphabet",
        r"D:\work\alpha",
        r"C:\work\beta\..\alpha",
        r"\\server\C$\work\alpha",
        r"\work\alpha",
        r"C:\work\alpha:stream",
        r"C:\work\alpha\NESTED~1",
    ] {
        assert_eq!(
            role(&registry, token(None, &[]), cwd, "t"),
            CallerRole::Unknown,
            "{cwd}"
        );
    }
    for transcript in [r"C:\t\Subagents\a.jsonl", "C:/t/subagents/a.jsonl"] {
        assert!(
            matches!(
                role(&registry, token(None, &[]), r"C:\work\alpha", transcript),
                CallerRole::OrchestratorSubagent(_)
            ),
            "{transcript}"
        );
    }
}

/// ´test:unit:windows-overlap-check-covers-more-than-membership´
#[test]
fn windows_overlap_check_covers_more_than_membership() {
    let (upper, lower) = (Path::new("C:\\W\\\u{c4}"), Path::new("C:\\w\\\u{e4}\\x"));
    assert!(may_be_beneath(lower, upper));
    assert!(!is_beneath(lower, upper));
    assert!(is_beneath(Path::new(r"\\?\c:\w\x"), Path::new(r"C:\W")));
    assert!(!may_be_beneath(Path::new(r"C:\wx"), Path::new(r"C:\w")));
}

/// ´test:unit:windows-deployment-refuses-paths-that-cannot-be-compared´
#[test]
fn windows_deployment_refuses_paths_that_cannot_be_compared() {
    let row = "LOOP_NAME=beta\nLOOP_SID=session\nLOOP_BOUNDARY=owner\nLOOP_CWD=C:\\work\\beta\nLOOP_STATE_ROOT=C:\\state-long\\beta\nLOOP_HOME=C:\\homes\\beta\nLOOP_ORCHESTRATOR_RUBRIC=C:\\rubrics\\beta.md\n";
    let registry = parse(&[row]);
    registry
        .validate_deployment_structure(None)
        .expect("long names");
    for (long, short) in [
        ("C:\\work\\", "C:\\WORK-L~1\\"),
        ("C:\\state-long\\", "C:\\STATE-~1\\"),
        ("C:\\homes\\", "C:\\homes~12\\"),
        ("beta.md", "BETA-L~1.MD"),
    ] {
        let aliased = parse(&[&row.replace(long, short)]);
        assert_eq!(aliased.entries().len(), 1, "{short}");
        let refusal = aliased
            .validate_deployment_structure(None)
            .expect_err(short)
            .to_string();
        assert!(
            refusal.contains("entry beta") && refusal.contains("alias"),
            "{refusal}"
        );
        for entry in aliased.entries() {
            assert!(
                matches!(
                    entry.validated_state_root(),
                    Err(RegistryError::Host(HostRefusal::Alias(_)))
                ),
                "{short}"
            );
        }
    }
    let shared = parse(&[&row.replace("C:\\state-long", r"\\localhost\C$\state")]);
    let refusal = shared
        .validate_deployment_structure(None)
        .expect_err("state root on a share");
    assert!(refusal.to_string().contains("plain path"), "{refusal}");

    for plain in [
        r"C:\estate\loops",
        r"\\?\C:\estate\loops",
        r"C:\estate\notes~draft",
        r"C:\estate\long-name~1",
    ] {
        let plain = Path::new(plain);
        registry
            .validate_root_layout(&[plain], Some(plain))
            .expect("comparable source");
    }
    for source in [
        r"C:\estate\..\homes\beta\owner.md",
        r"\\?\C:\homes\.\beta\owner.md",
        r"\\localhost\C$\homes\beta\owner.md",
        r"\homes\beta\owner.md",
        r"C:homes\beta\owner.md",
        "owner.md",
    ] {
        let source = Path::new(source);
        for refusal in [
            registry.validate_root_layout(&[source], None),
            registry.validate_root_layout(&[], Some(source)),
        ] {
            assert!(
                matches!(
                    refusal,
                    Err(RegistryError::Host(HostRefusal::PathForm(ref path))) if path == source
                ),
                "{}",
                source.display()
            );
        }
    }
    assert!(matches!(
        registry.validate_root_layout(&[Path::new(r"C:\HOMES-~1\beta\owner.md")], None),
        Err(RegistryError::Host(HostRefusal::Alias(_)))
    ));
}

/// ´test:unit:windows-state-root-refuses-an-alias-of-its-path´
#[test]
fn windows_state_root_refuses_an_alias_of_its_path() {
    let fixture = Fixture::new("alias");
    let root = fixture.directory("state-root-long", &private());
    let upper = fixture.path().join("STATE-ROOT-LONG");
    for path in [&root, &upper] {
        open_state_root(path).expect("own path");
        open_state_root_for_review(path).expect("own path for review");
    }
    // The volume decides whether it generates short names. Without one the path is absent.
    let alias = fixture.path().join("STATE-~1");
    let generated = alias.is_dir();
    for refusal in [open_state_root(&alias), open_state_root_for_review(&alias)] {
        match refusal {
            Err(RegistryError::Host(HostRefusal::Alias(path))) => {
                assert!(generated);
                assert_eq!(path, alias);
            }
            Err(RegistryError::DirectoryMetadata(error)) => {
                assert!(!generated);
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("alias must be refused: {:?}", other.map(drop)),
        }
    }
}

/// ´test:unit:windows-deployment-requires-boundary-and-distinct-places´
#[test]
fn windows_deployment_requires_boundary_and_distinct_places() {
    let row = |name: &str, tail: &str| {
        format!(
            "LOOP_NAME={name}\nLOOP_CWD=C:\\work\\{name}\nLOOP_SID=session-{name}\nLOOP_STATE_ROOT=C:\\state\\{name}\n{tail}"
        )
    };
    let check = |rows: &[&str], identity: Option<TokenIdentity>| {
        let registry = parse(rows);
        assert_eq!(registry.entries().len(), rows.len());
        registry
            .validate_deployment_structure(identity)
            .map_err(|error| error.to_string())
    };
    let alpha = row("alpha", "LOOP_BOUNDARY=owner\n");
    let beta = row("beta", "LOOP_BOUNDARY=owner\n");
    assert_eq!(check(&[&alpha, &beta], None), Ok(()));

    let nested = beta.replace("C:\\work\\beta", "c:\\WORK\\Alpha\\inner");
    let state = beta.replace("C:\\state\\beta", "C:\\State\\ALPHA\\inner");
    let renamed = beta.replace("NAME=beta", "NAME=ALPHA");
    let undeclared = row("alpha", "");
    let service = row("alpha", "LOOP_BOUNDARY=entry-service\n");
    for (rows, reason) in [
        (vec![alpha.as_str(), nested.as_str()], "LOOP_CWD"),
        (
            vec![alpha.as_str(), state.as_str()],
            "overlapping state roots",
        ),
        (vec![alpha.as_str(), renamed.as_str()], "LOOP_NAME"),
        (vec![undeclared.as_str()], "LOOP_BOUNDARY is required"),
        (
            vec![service.as_str()],
            "identity-strength-insufficient: LOOP_BOUNDARY=entry-service requires proof",
        ),
    ] {
        let refusal = check(&rows, None).expect_err(reason);
        assert!(refusal.contains(reason), "{refusal}");
    }

    let staffed = with_workers(
        &row("alpha", "LOOP_BOUNDARY=owner\nLOOP_HOME=C:\\homes\\alpha\n"),
        "build-1",
    );
    assert_eq!(check(&[&staffed], Some(token(None, &[]))), Ok(()));
    let refusal = check(&[&staffed], Some(token(None, &[run("alpha", "build-1")])))
        .expect_err("deployment by a worker");
    assert!(refusal.contains("LOOP_WORKERS"), "{refusal}");
}

/// ´test:unit:windows-deployment-keeps-a-lock-loop-outside-its-closed-home´
#[test]
fn windows_deployment_keeps_a_lock_loop_outside_its_closed_home() {
    const HOME: &str = "LOOP_HOME=C:\\homes\\alpha\n";
    let row = |boundary: &str, tail: &str| {
        format!(
            "{ALPHA}LOOP_SID=session\nLOOP_STATE_ROOT=C:\\state\\alpha\nLOOP_BOUNDARY={boundary}\n{tail}"
        )
    };
    let check = |row: &str| {
        let registry = parse(&[row]);
        assert_eq!(registry.entries().len(), 1, "{row}");
        registry
            .validate_deployment_structure(Some(token(None, &[])))
            .map_err(|error| error.to_string())
    };
    assert_eq!(check(&row("lock", HOME)), Ok(()));

    // The same rows pass with the boundary that closes nothing.
    let staffed = with_workers(HOME, "build-1");
    for (tail, reason) in [
        ("", "LOOP_BOUNDARY=lock requires LOOP_HOME"),
        (
            staffed.as_str(),
            "host-unsupported: LOOP_WORKERS with LOOP_BOUNDARY=lock requires run directories outside the lock",
        ),
    ] {
        assert_eq!(check(&row("owner", tail)), Ok(()));
        let refusal = check(&row("lock", tail)).expect_err(reason);
        assert!(refusal.contains(reason), "{refusal}");
    }

    let inside = row("lock", HOME).replace("C:\\state\\alpha", "C:\\homes\\alpha\\state");
    let refusal = check(&inside).expect_err("state root in the closed home");
    assert!(refusal.contains("inside registered LOOP_HOME"), "{refusal}");
}

/// ´test:unit:windows-role-of-a-lock-loop-follows-its-checkout´
#[test]
fn windows_role_of_a_lock_loop_follows_its_checkout() {
    let registry = parse(&[&format!(
        "{ALPHA}LOOP_BOUNDARY=lock\nLOOP_HOME=C:\\homes\\alpha\n"
    )]);
    assert!(matches!(
        role(&registry, token(None, &[]), r"C:\work\alpha", "t"),
        CallerRole::Orchestrator(_)
    ));
    // The lock gives an entered process no marker, so nothing makes its closed home a checkout.
    assert_eq!(
        role(&registry, token(None, &[]), r"C:\homes\alpha", "t"),
        CallerRole::Unknown
    );
}
