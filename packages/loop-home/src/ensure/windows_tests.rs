//! Windows siblings of the ensure-step cases that hold under access rules.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};

use super::{
    EnsureClass, EnsureCounts, RootAction, RootIdentity, RootRule, StandardRoot, create_row,
    ensure_roots, ensure_roots_entry, inspect_roots, inspect_roots_entry, standard_roots,
};
use crate::allocations::tests::junction;
use crate::registry::Boundary;

/// A home with the three class roots, removed with its content.
pub struct Fixture {
    pub home: PathBuf,
    pub rows: Vec<StandardRoot>,
    pub identity: RootIdentity,
}

impl Fixture {
    pub fn new(label: &str) -> Self {
        let name = format!("loop-home-{label}-{}", std::process::id());
        let home = std::env::temp_dir().join(&name);
        let fixture = Self {
            rows: standard_roots(&home, "alpha"),
            identity: RootIdentity::admit("fixture", Boundary::Owner).expect("owner boundary"),
            home,
        };
        fixture.add("", &AccessPolicy::owner_only(fixture.owner()));
        // The class roots keep a further reader, which no step may take away.
        for class in [".var", ".cache", ".config"] {
            fixture.add(
                class,
                &AccessPolicy::owner_and_readers(fixture.owner(), worker()),
            );
        }
        fixture
    }

    pub fn owner(&self) -> Principal {
        self.identity.owner.clone()
    }

    pub fn tree_rule(&self) -> AccessPolicy {
        AccessPolicy::owner_only(self.owner()).for_subtree()
    }

    /// A rule by which another identity can add entries.
    pub fn shared_rule(&self) -> AccessPolicy {
        AccessPolicy::drop_box(self.owner(), worker())
    }

    /// Create a directory below the home, or the home itself for an empty path.
    pub fn add(&self, relative: &str, policy: &AccessPolicy) {
        let path: PathBuf = self.home.join(relative).components().collect();
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        create_dir_with(&parent, path.file_name().expect("name"), policy).expect("directory");
    }

    fn ensure(&self) -> (EnsureCounts, String) {
        let mut report = Vec::new();
        let counts = ensure_roots(&self.rows, &self.identity, &mut report).expect("ensure");
        (counts, String::from_utf8(report).expect("UTF-8 report"))
    }

    fn status(&self) -> u8 {
        inspect_roots(&self.rows, &self.identity)
            .expect("inspection")
            .status()
    }

    fn row(&self, relative: &str) -> &StandardRoot {
        let path = self.home.join(relative);
        self.rows
            .iter()
            .find(|row| row.path == path)
            .expect("declared row")
    }

    /// Both steps refuse one row, and the preparing one changes nothing.
    fn assert_refused(&self, relative: &str, reason: &str) {
        let path = self.home.join(relative);
        let present = |rows: &[StandardRoot]| {
            rows.iter()
                .map(|row| row.path.symlink_metadata().is_ok())
                .collect::<Vec<_>>()
        };
        let before = present(&self.rows);
        let inspection = inspect_roots(&self.rows, &self.identity).expect("inspection");
        assert_eq!(inspection.status(), 4, "{relative}");
        assert!(
            inspection.observations.iter().any(|row| {
                row.path == path
                    && matches!(&row.action, RootAction::Refuse(found) if found.contains(reason))
            }),
            "{}",
            inspection.to_json()
        );
        let mut report = Vec::new();
        let failure =
            ensure_roots(&self.rows, &self.identity, &mut report).expect_err("refused home");
        assert_eq!(failure.path, path);
        assert!(failure.reason.contains(reason), "{failure}");
        assert_eq!(report, Vec::<u8>::new());
        assert_eq!(present(&self.rows), before);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.home);
    }
}

fn worker() -> Principal {
    Principal::for_role("alpha", Role::Workers).expect("worker identity")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 fixture path")
}

/// ´claim:loophome:windows-standard-roots-match-the-whole-declared-table´
/// ´test:unit:windows-standard-roots-pin-all-table-rows´
#[test]
fn windows_standard_roots_pin_all_table_rows() {
    use EnsureClass::{Checked, Created, CreatedWhenParentPresent, WhenPresent};
    use RootRule::{LaneAncestor, Loop, LoopShared, Owner, OwnerTraversed, Policy};
    let expected = [
        (r".var", OwnerTraversed, Checked),
        (r".cache", OwnerTraversed, Checked),
        (r".var\loops", OwnerTraversed, Created),
        (r".var\loops\alpha", OwnerTraversed, Created),
        (r".var\loops\alpha\private", Loop, Created),
        (r".var\loops\alpha\private\.run", Loop, Created),
        (r".var\loops\alpha\private\.config", Loop, Created),
        (r".var\loops\alpha\private\.local", Loop, Created),
        (r".var\loops\alpha\private\.local\bin", Loop, Created),
        (r".var\loops\alpha\private\.local\share", Loop, Created),
        (r".var\loops\alpha\private\.local\state", Loop, Created),
        (r".var\loops\alpha\shared", LoopShared, Created),
        (r".var\loops\alpha\src", Loop, Created),
        (r".var\loops\alpha\direct", Loop, Created),
        (r".var\loops\alpha\policy", Policy, Created),
        (r".var\loops\alpha\runs", OwnerTraversed, Created),
        (r".var\loops\alpha\waits", Owner, Created),
        (r".config\loops", Owner, Created),
        (r".config\loops\alpha", Owner, Created),
        (r".config\loops\alpha\lanes", Owner, Created),
        (r".config\loops\alpha\lanes\keys", Owner, Created),
        (r".config\loops\alpha\private", Loop, WhenPresent),
        (r".config\loops\alpha\private\ssh", Loop, WhenPresent),
        (r".config\loops\alpha\private\gpg", Loop, WhenPresent),
        (
            r".config\loops\alpha\private\gh",
            Loop,
            CreatedWhenParentPresent,
        ),
        (r".cache\loops", OwnerTraversed, Created),
        (r".cache\loops\alpha", OwnerTraversed, Created),
        (r".cache\loops\alpha\cache", Loop, Created),
        (r".cache\loops\alpha\tmp", OwnerTraversed, Created),
        (r".cache\loops\alpha\tmp\files", Loop, Created),
        (r".cache\loops\alpha\tmp\lanes", LaneAncestor, Created),
        (r".cache\loops\alpha\tmp\session", Owner, Created),
    ];
    let rows = standard_roots(Path::new(r"D:\fixture"), "alpha");
    let found = rows
        .iter()
        .map(|row| (text(&row.path).to_owned(), row.rule, row.ensure))
        .collect::<Vec<_>>();
    let expected = expected
        .map(|(path, rule, ensure)| (format!(r"D:\fixture\{path}"), rule, ensure))
        .to_vec();
    assert_eq!(found, expected);
}

/// The inspection predicts the step, every row carries its exact rule, and a second
/// run has nothing to report.
///
/// ´claim:loophome:windows-ensure-creates-the-predicted-rows-in-order-with-exact-rules´
/// ´test:unit:windows-ensure-creates-all-required-rows-in-order´
#[test]
fn windows_ensure_creates_all_required_rows_in_order() {
    let fixture = Fixture::new("create");
    let inspection = inspect_roots(&fixture.rows, &fixture.identity).expect("inspection");
    assert_eq!(inspection.status(), 3);
    assert_eq!(inspection.observations.len(), fixture.rows.len() + 1);
    assert!(!fixture.row(".var/loops").path.exists());

    let (counts, report) = fixture.ensure();
    assert_eq!(counts, inspection.would_counts());
    assert_eq!((counts.created, counts.corrected), (26, 0));
    let mut expected = String::new();
    for row in &fixture.rows {
        match row.ensure {
            EnsureClass::Created => {
                writeln!(
                    expected,
                    "created {} {}",
                    row.path.display(),
                    row.rule_name()
                )
                .expect("expected report");
                let dir = Dir::open_root(&row.path).expect("created row");
                verify_exact(dir.as_handle(), &row.rule.policy(&fixture.owner()))
                    .expect("exact rule");
            }
            EnsureClass::Checked => {
                let dir = Dir::open_root(&row.path).expect("class root");
                let rule = AccessPolicy::owner_and_readers(fixture.owner(), worker());
                verify_exact(dir.as_handle(), &rule).expect("unchanged class root");
            }
            _ => assert!(!row.path.exists(), "{}", row.path.display()),
        }
    }
    assert_eq!(report, expected);
    assert!(report.contains("private loop-private=owner-only-tree\n"));

    // What a program creates in a loop directory is the owner's alone as well.
    let file = fixture.home.join(".var/loops/alpha/private/note");
    std::fs::write(&file, b"note").expect("private file");
    let held = Dir::open_root(file.parent().expect("private")).expect("held private");
    let held = held
        .open_file(Path::new("note"), Access::Read)
        .expect("held file");
    let found = verify_exact(held.as_handle(), &fixture.tree_rule())
        .expect_err("a passed entry is not protected")
        .to_string();
    assert!(found.ends_with("unprotected, [owner full]"), "{found}");

    assert_eq!(fixture.status(), 0);
    assert_eq!(fixture.ensure(), (EnsureCounts::default(), String::new()));
    assert_eq!(std::fs::read(&file).expect("kept file"), b"note");
}

/// ´claim:loophome:windows-ensure-corrects-differing-rules-to-exactly-the-declared-ones´
/// ´test:unit:windows-ensure-corrects-a-differing-rule´
#[test]
fn windows_ensure_corrects_a_differing_rule() {
    let fixture = Fixture::new("correct");
    // The first is wider than declared, the second only reaches further.
    for (relative, rule) in [
        (".var/loops", AccessPolicy::owner_only(fixture.owner())),
        (
            ".var/loops/alpha",
            AccessPolicy::owner_only(fixture.owner()),
        ),
        (".var/loops/alpha/private", fixture.tree_rule()),
        (".var/loops/alpha/shared", fixture.shared_rule()),
        (".config/loops", fixture.tree_rule()),
    ] {
        fixture.add(relative, &rule);
    }
    let predicted = inspect_roots(&fixture.rows, &fixture.identity).expect("inspection");
    assert_eq!(predicted.status(), 3);
    let (counts, report) = fixture.ensure();
    assert_eq!(counts, predicted.would_counts());
    assert_eq!(counts.corrected, 2);
    let (shared, custody) = (
        fixture.row(".var/loops/alpha/shared"),
        fixture.row(".config/loops"),
    );
    assert!(
        report.ends_with(&format!(
            "corrected {} unrecognized loop-shared=owner-only-tree\ncorrected {} owner-only-tree owner-private=owner-only\n",
            shared.path.display(),
            custody.path.display()
        )),
        "{report}"
    );
    for row in [shared, custody] {
        let dir = Dir::open_root(&row.path).expect("corrected row");
        verify_exact(dir.as_handle(), &row.rule.policy(&fixture.owner())).expect("exact rule");
    }
    assert_eq!(fixture.status(), 0);
}

/// A file made under a wide rule keeps it, so its directory is not reported as
/// corrected. A copy made after the correction is the owner's alone.
///
/// ´claim:loophome:windows-ensure-refuses-to-correct-a-rule-above-content-that-keeps-its-own´
/// ´test:unit:windows-ensure-refuses-to-correct-a-rule-above-content´
#[test]
fn windows_ensure_refuses_to_correct_a_rule_above_content() {
    let fixture = Fixture::new("content");
    fixture.ensure();
    let tier = ".config/loops/alpha/private";
    let ssh = format!("{tier}/ssh");
    let wide = AccessPolicy::owner_and_readers(fixture.owner(), worker()).for_subtree();
    fixture.add(tier, &fixture.tree_rule());
    fixture.add(&ssh, &wide);
    let key = fixture.home.join(&ssh).join("key");
    std::fs::write(&key, b"fixture").expect("file under the wide rule");
    fixture.assert_refused(&ssh, "content key would keep its own rule");
    let dir = Dir::open_root(&fixture.row(&ssh).path).expect("refused row");
    verify_exact(dir.as_handle(), &wide).expect("unchanged rule");
    drop(dir);

    std::fs::remove_file(&key).expect("emptied directory");
    let (counts, report) = fixture.ensure();
    // The other new row is `gh`, which follows the tier.
    assert_eq!((counts.created, counts.corrected), (1, 1), "{report}");
    std::fs::write(&key, b"fixture").expect("file under the declared rule");
    assert_eq!(fixture.status(), 0);
}

/// ´claim:loophome:windows-ensure-adds-gh-below-an-existing-custody-tier-and-leaves-gpg-absent´
/// ´test:unit:windows-custody-rows-follow-an-existing-tier´
#[test]
fn windows_custody_rows_follow_an_existing_tier() {
    let fixture = Fixture::new("tier");
    fixture.ensure();
    let tier = ".config/loops/alpha/private";
    fixture.add(tier, &fixture.shared_rule());
    fixture.add(&format!("{tier}/ssh"), &fixture.tree_rule());
    let (counts, report) = fixture.ensure();
    assert_eq!((counts.created, counts.corrected), (1, 1));
    assert_eq!(
        report,
        format!(
            "created {} loop-private=owner-only-tree\ncorrected {} unrecognized loop-private=owner-only-tree\n",
            fixture.row(&format!("{tier}/gh")).path.display(),
            fixture.row(tier).path.display()
        )
    );
    assert!(!fixture.row(&format!("{tier}/gpg")).path.exists());
}

/// ´claim:loophome:windows-ensure-refuses-absent-foreign-and-replaceable-class-roots´
/// ´test:unit:windows-ensure-refuses-unsafe-class-roots´
#[test]
fn windows_ensure_refuses_unsafe_class_roots() {
    let fixture = Fixture::new("class-missing");
    std::fs::remove_dir(fixture.home.join(".var")).expect("class root removal");
    fixture.assert_refused(".var", "no object has this name");
    let inspection = inspect_roots(&fixture.rows, &fixture.identity).expect("inspection");
    assert!(inspection.observations.iter().any(|row| {
        row.path == fixture.row(".var/loops").path
            && row.kind == "unseen"
            && matches!(row.action, RootAction::Unseen(_))
    }));

    for class in [".var", ".config"] {
        let fixture = Fixture::new(&format!("class-shared{class}"));
        std::fs::remove_dir(fixture.home.join(class)).expect("class root removal");
        fixture.add(class, &fixture.shared_rule());
        fixture.assert_refused(class, "untrusted-replacer");
    }

    let mut fixture = Fixture::new("class-foreign");
    fixture.identity.owner = worker();
    fixture.assert_refused(".var", "owner role other, expected owner");

    let fixture = Fixture::new("home-shared");
    let shared = fixture.home.join(".var/home");
    fixture.add(".var/home", &fixture.shared_rule());
    let rows = standard_roots(&shared, "alpha");
    let failure = ensure_roots(&rows, &fixture.identity, &mut Vec::new())
        .expect_err("a home that others can replace");
    assert_eq!(failure.path, shared);
    assert!(failure.reason.contains("untrusted-replacer"), "{failure}");
}

/// ´claim:loophome:windows-ensure-refuses-links-files-and-unexpected-content-without-change´
/// ´test:unit:windows-ensure-refuses-links-files-and-unexpected-content´
#[test]
fn windows_ensure_refuses_links_files_and_unexpected_content() {
    let fixture = Fixture::new("linked");
    let link = fixture.home.join(".var/loops");
    fixture.add("elsewhere", &fixture.tree_rule());
    junction(&link, &fixture.home.join("elsewhere"));
    fixture.assert_refused(".var/loops", "is a link");
    std::fs::remove_dir(&link).expect("link removal");
    std::fs::write(&link, b"file").expect("file at a root");
    fixture.assert_refused(".var/loops", "not a directory");

    let fixture = Fixture::new("populated");
    let owner = AccessPolicy::owner_only(fixture.owner());
    fixture.add(".var/loops", &owner);
    fixture.add(".var/loops/alpha", &owner);
    let foreign = fixture.home.join(".var/loops/alpha/foreign");
    std::fs::write(&foreign, b"fixture").expect("foreign entry");
    fixture.assert_refused(".var/loops/alpha", "holds entries without private/");
    std::fs::remove_file(&foreign).expect("foreign entry removal");
    fixture.ensure();
    std::fs::write(&foreign, b"fixture").expect("entry beside private");
    assert_eq!(fixture.status(), 0);

    for junction_root in [".cache/loops/alpha", ".cache/loops/alpha/tmp"] {
        let stray = fixture.home.join(junction_root).join("stray");
        std::fs::write(&stray, b"fixture").expect("stray entry");
        fixture.assert_refused(junction_root, "unexpected junction child stray");
        std::fs::remove_file(&stray).expect("stray entry removal");
    }
}

/// A row that appears after the inspection is judged like one that was there before.
///
/// ´claim:loophome:windows-ensure-judges-a-row-made-meanwhile-like-an-existing-one´
/// ´test:unit:windows-ensure-judges-a-row-made-meanwhile´
#[test]
fn windows_ensure_judges_a_row_made_meanwhile() {
    let fixture = Fixture::new("meanwhile");
    let row = fixture.row(".var/loops");
    let parent = Dir::open_root(&fixture.home.join(".var")).expect("held parent");
    let create = || create_row(&parent, row, &fixture.rows, &fixture.identity);
    let (made, existing) = create().expect("new row");
    assert!(existing.is_none());
    drop(made);
    let action = |expected: &RootAction| {
        let (_dir, existing) = create().expect("existing row");
        assert_eq!(existing.expect("comparison").action, *expected);
    };
    action(&RootAction::Nothing);
    std::fs::remove_dir(&row.path).expect("row removal");
    fixture.add(".var/loops", &fixture.shared_rule());
    action(&RootAction::Correct);
    std::fs::remove_dir(&row.path).expect("row removal");
    junction(&row.path, &fixture.home.join(".cache"));
    let failure = create().expect_err("link");
    assert!(failure.reason.contains("is a link"), "{failure}");
    std::fs::remove_dir(&row.path).expect("link removal");
}

/// ´claim:loophome:windows-private-steps-refuse-unsupported-boundaries-and-malformed-words-without-effect´
/// ´test:unit:windows-private-steps-refuse-the-service-boundary-and-malformed-words´
#[test]
fn windows_private_steps_refuse_the_service_boundary_and_malformed_words() {
    let fixture = Fixture::new("entry-refusal");
    let home = text(&fixture.home).to_owned();
    let report = fixture.home.join("report");
    std::fs::write(&report, b"").expect("report");
    let report = text(&report).to_owned();
    let refuse = |words: &[&str]| {
        let (mut ensure, mut inspect) = (Vec::new(), Vec::new());
        assert_eq!(ensure_roots_entry(words, &mut ensure), 2, "{words:?}");
        assert_eq!(inspect_roots_entry(words, &mut inspect), 2, "{words:?}");
        assert_eq!(std::fs::read(&report).expect("report"), b"");
        assert!(!fixture.row(".var/loops").path.exists());
        assert!(!fixture.row(".config/loops").path.exists());
        [ensure, inspect].map(|bytes| String::from_utf8(bytes).expect("UTF-8 refusal"))
    };
    for (command, line) in ["ensure-roots", "inspect-roots"].into_iter().zip(refuse(&[
        "entry-service",
        "alpha",
        &home,
        &report,
    ])) {
        assert_eq!(
            line,
            format!("identity-strength-insufficient: {command} accepts [Entry], found Owner\n")
        );
    }
    assert_eq!(
        refuse(&["lock", "alpha", &home, &report])[0],
        "host-unsupported: ensure-roots requires entry-program-provisioning\n"
    );
    for words in [
        &[][..],
        &["owner", "alpha", &home],
        &["owner", "alpha", &home, &report, "extra"],
        &["41001", "alpha", &home, &report],
        &["owner", "alpha", "home", &report],
        &["owner", "alpha", &home, "report"],
    ] {
        let [ensure, inspect] = refuse(words);
        assert_eq!(
            ensure,
            "usage: superloop ensure-roots BOUNDARY NAME HOME REPORT\n"
        );
        assert_eq!(
            inspect,
            "usage: superloop inspect-roots BOUNDARY NAME HOME REPORT\n"
        );
    }
    assert_eq!(
        refuse(&["owner", "Alpha", &home, &report])[0],
        "bad loop name: Alpha\n"
    );
    assert!(refuse(&["owner", "nul", &home, &report])[0].starts_with("name-not-representable: "));
}

/// ´claim:loophome:windows-private-steps-report-only-into-an-existing-file´
/// ´test:unit:windows-private-steps-append-their-reports´
#[test]
fn windows_private_steps_append_their_reports() {
    let fixture = Fixture::new("entry-report");
    let path = fixture.home.join("report");
    let words = ["owner", "alpha", text(&fixture.home), text(&path)].map(OsStr::new);
    let mut error = Vec::new();
    assert_eq!(ensure_roots_entry(words, &mut error), 2);
    assert!(!error.is_empty() && !fixture.row(".var/loops").path.exists());
    assert_eq!(inspect_roots_entry(words, &mut error), 1);

    let mut run = |step: fn(_, &mut _) -> u8| {
        std::fs::write(&path, b"").expect("report");
        error.clear();
        let status = step(words, &mut error);
        assert!(error.is_empty(), "{}", String::from_utf8_lossy(&error));
        (
            status,
            std::fs::read_to_string(&path).expect("UTF-8 report"),
        )
    };
    let (status, before) = run(inspect_roots_entry);
    assert_eq!(status, 3);
    assert!(before.starts_with("inspection 3 26 0\n["), "{before}");
    let (status, report) = run(ensure_roots_entry);
    assert_eq!(status, 0);
    assert_eq!(report.matches("created ").count(), 26);
    assert!(
        report
            .lines()
            .last()
            .is_some_and(|line| line.starts_with("wall "))
    );
    let (status, after) = run(inspect_roots_entry);
    assert_eq!(status, 0);
    assert!(
        after.starts_with("inspection 0 0 0\n[{\"action\":\"nothing\",\"kind\":\"directory\",\"owner_role\":\"owner\",\"path\":"),
        "{after}"
    );
    assert!(
        after.contains(
            "\"required\":\"loop-private=owner-only-tree\",\"rule\":\"owner-only-tree\"}"
        )
    );
}
