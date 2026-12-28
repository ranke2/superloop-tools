//! The built sign-in home commands on Windows, below an invented profile.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessPolicy, apply, create_dir_with, create_new_with, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::lock::{FileLock, LockMode};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const SECRET: &[u8] = b"synthetic refresh secret";

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// The owner's rule plus a reader, which no private object may carry.
fn shared() -> AccessPolicy {
    AccessPolicy::owner_and_readers(
        Principal::current().expect("own identity"),
        Principal::for_role("alpha", Role::Workers).expect("worker identity"),
    )
}

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().expect("profile"),
        };
        fixture.write("key", "synthetic key\n");
        fixture.write(
            ".local/share/orchestration-instance/docs/tools/worker-charter.md",
            "published worker charter\n",
        );
        fixture.write(
            ".config/loops/registry.toml",
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{name = 'alpha', boundary = 'owner', launch = 'work/alpha', session = 'fixture-session'}]\n",
        );
        fixture.write(
            ".local/share/orchestration-instance/servers.md",
            "## Node routes\n|node|status|hostname|port|host_key_algorithm|host_key|loop|account|worker_alias|session_alias|worker_identity|session_identity|\n|---|---|---|---|---|---|---|---|---|---|---|---|\n|node-a|active|192.0.2.1|22|ssh-ed25519|AAAA|alpha|fixture|node-a-worker|node-a-session|C:/fictional/key|~/.ssh/session-key|\n",
        );
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("fixture folder");
        fs::write(path, text).expect("fixture file");
    }

    fn home(&self) -> PathBuf {
        self.path(".config/loops/alpha/codex")
    }

    fn record(&self) -> PathBuf {
        self.path(".local/share/superloop-tools/loops.d/alpha.env")
    }

    fn command(&self, action: &str, words: &[&str]) -> Command {
        let mut command = self.keyless(action, words);
        command.arg("--key").arg(self.path("key"));
        command
    }

    /// A child with the fixture as profile and a foreign `HOME`, which it must ignore.
    fn keyless(&self, action: &str, words: &[&str]) -> Command {
        let mut command = Command::new(LANE);
        command
            .args([action, "--backend", "codex", "alpha"])
            .args(words)
            .env("USERPROFILE", self.root.path())
            .env("HOME", self.path("foreign"))
            .env_remove("ENTER_LOOP_REGISTRY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn prepare(&self) -> Output {
        self.command("prepare-signin-home", &[])
            .output()
            .expect("preparation")
    }

    fn check(&self) -> (Option<i32>, Value) {
        let output = self
            .command("check-signin-home", &[])
            .output()
            .expect("check");
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {output:?}"));
        (output.status.code(), report)
    }

    fn claude_home(&self) -> PathBuf {
        self.path(".config/loops/alpha/claude")
    }

    /// One form of the Claude home preparation, with the environment of [`Self::command`].
    fn claude(&self, words: &[&str]) -> Command {
        let mut command = Command::new(LANE);
        command
            .args(["prepare-signin-home", "--backend", "claude", "alpha"])
            .args(words)
            .env("USERPROFILE", self.root.path())
            .env("HOME", self.path("foreign"))
            .stdin(Stdio::null());
        command
    }

    fn claude_report(&self, words: &[&str]) -> Value {
        let output = self.claude(words).output().expect("Claude preparation");
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).expect("Claude report")
    }

    /// Preview the Claude home and apply that preview, which it returns.
    fn claude_apply(&self) -> Value {
        let preview = self.claude_report(&["--dry-run"]);
        assert_eq!(preview["outcome"], "preview");
        let applied = self.claude_report(&["--expect-digest", digest(&preview)]);
        assert_eq!(applied["outcome"], "applied");
        assert_eq!(applied["plan"], preview["plan"]);
        preview
    }

    /// Run one digest-bound form: a preview without `digest`, else its application.
    fn upkeep(&self, form: &str, digest: Option<&str>, words: &[&str]) -> Command {
        let mut command = self.command("prepare-signin-home", &[form]);
        match digest {
            None => command.arg("--dry-run"),
            Some(digest) => command.args(["--expect-digest", digest]),
        };
        command.args(words);
        command
    }

    fn preview(&self, form: &str) -> Value {
        report(&mut self.upkeep(form, None, &[]))
    }

    fn apply(&self, form: &str, preview: &Value) -> Value {
        let digest = preview["digest"].as_str().expect("digest");
        report(&mut self.upkeep(form, Some(digest), &[]))
    }

    /// Give the registered node another port.
    fn move_node(&self) {
        self.edit_nodes(|source| source.replace("|22|", "|2222|"));
    }

    fn edit_nodes(&self, edit: impl Fn(&str) -> String) {
        let path = self.path(".local/share/orchestration-instance/servers.md");
        let source = fs::read_to_string(&path).expect("registry");
        let edited = edit(&source);
        assert_ne!(edited, source);
        fs::write(path, edited).expect("edited registry");
    }

    /// Place a Claude home with the named rule beside the prepared Codex home.
    fn place_claude_home(&self, rule: &AccessPolicy, ssh: Option<&str>) -> PathBuf {
        let folder = Dir::open_root(&self.path(".config/loops/alpha")).expect("loop folder");
        let home = create_dir_with(&folder, OsStr::new("claude"), rule).expect("Claude home");
        if let Some(ssh) = ssh {
            create_new_with(&home, OsStr::new("ssh_config"), &private())
                .expect("Claude configuration")
                .write_all(ssh.as_bytes())
                .expect("Claude configuration text");
        }
        self.path(".config/loops/alpha/claude")
    }

    /// Replace the worker key by one with the named rule.
    fn key(&self, rule: &AccessPolicy) {
        fs::remove_file(self.path("key")).expect("removed key");
        let root = Dir::open_root(self.root.path()).expect("held profile");
        create_new_with(&root, OsStr::new("key"), rule)
            .expect("key")
            .write_all(b"synthetic key")
            .expect("key content");
    }

    /// Everything beside the homes whose name marks an unfinished one.
    fn leftovers(&self) -> Vec<String> {
        names(&self.path(".config/loops/alpha"))
            .into_iter()
            .filter(|name| name.contains(".new."))
            .collect()
    }

    /// Place a canonical sign-in with the named rules for its folder and its file.
    fn sign_in(&self, folder: &AccessPolicy, file: &AccessPolicy) {
        let lanes = self.path(".config/loops/alpha/lanes");
        fs::create_dir_all(&lanes).expect("lanes folder");
        let lanes = Dir::open_root(&lanes).expect("held folder");
        let folder = create_dir_with(&lanes, OsStr::new("codex"), folder).expect("sign-in");
        create_new_with(&folder, OsStr::new("auth.json"), file)
            .expect("sign-in file")
            .write_all(SECRET)
            .expect("sign-in content");
    }
}

fn digest(report: &Value) -> &str {
    report["digest"].as_str().expect("digest")
}

fn has_finding(report: &Value, name: &str) -> bool {
    let findings = report["report"]["findings"].as_array().expect("findings");
    findings.iter().any(|finding| finding["name"] == name)
}

fn report(command: &mut Command) -> Value {
    let output = command.output().expect("upkeep");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("upkeep report")
}

fn names(folder: &Path) -> Vec<String> {
    let mut names = fs::read_dir(folder)
        .map(|entries| {
            entries
                .map(|entry| {
                    let name = entry.expect("entry").file_name();
                    name.into_string().expect("Unicode name")
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    names.sort_unstable();
    names
}

/// Content and write time of every file of a home.
fn contents(home: &Path) -> BTreeMap<String, (Vec<u8>, std::time::SystemTime)> {
    names(home)
        .into_iter()
        .map(|name| {
            let path = home.join(&name);
            let written = fs::metadata(&path).and_then(|data| data.modified());
            let bytes = fs::read(&path).expect("home file");
            (name, (bytes, written.expect("write time")))
        })
        .collect()
}

fn junction(link: &Path, target: &Path) {
    // `mklink` reads a name after a forward slash as an option.
    let native = |path: &Path| path.components().collect::<PathBuf>();
    let output = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(native(link))
        .arg(native(target))
        .output()
        .expect("junction command");
    assert!(output.status.success(), "{output:?}");
}

fn assert_refused(output: &Output, status: i32, reason: &str) {
    let text = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert!(text.contains(reason), "{text}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

/// # Panics
/// Panics if the home is not private and complete up to the named missing sign-in, or a
/// second preparation changes it.
/// ´test:integration:windows-signin-home-is-prepared-once-and-names-its-missing-part´
#[test]
fn windows_signin_home_is_prepared_once_and_names_its_missing_part() {
    let fixture = Fixture::new();
    assert_eq!(fixture.check().0, Some(1));
    assert!(!fixture.path(".config/loops/alpha").exists());
    let output = fixture.prepare();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"CODEX-HOME alpha INCOMPLETE missing=sign-in\n"
    );
    let home = fixture.home();
    assert_eq!(
        names(&home),
        [
            "AGENTS.md",
            "config.toml",
            "known_hosts.routes",
            "ssh_config"
        ]
    );
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
    let held = Dir::open_root(&home).expect("held home");
    verify_exact(held.as_handle(), &private().for_subtree()).expect("private home");
    for name in names(&home) {
        let file = held
            .open_file(Path::new(&name), Access::Read)
            .expect("home file");
        verify_exact(file.as_handle(), &private()).expect("private file");
    }
    drop(held);
    let read = |name: &str| fs::read_to_string(home.join(name)).expect("home text");
    assert_eq!(read("AGENTS.md"), "published worker charter\n");
    assert_eq!(read("known_hosts.routes").lines().count(), 2);
    let ssh = read("ssh_config");
    assert!(ssh.contains("  GlobalKnownHostsFile NUL\n"), "{ssh}");
    assert!(!ssh.contains('\\'), "{ssh}");
    let record = fs::read_to_string(fixture.record()).expect("record");
    let project = fixture.path(r"work\alpha").display().to_string();
    assert!(
        record.contains(&format!("\nLOOP_CWD={project}\nLOOP_BOUNDARY=owner\n")),
        "{record}"
    );
    assert!(read("config.toml").contains(&project.replace('\\', "\\\\")));

    let before = contents(&home);
    assert_refused(&fixture.prepare(), 3, "home already exists");
    assert_eq!(contents(&home), before);
    let (status, report) = fixture.check();
    assert_eq!(status, Some(1), "{report}");
    assert_eq!(report["missing"], json!(["sign-in"]));
    assert_eq!(report["varied"], json!([]));
    assert_eq!(contents(&home), before);
}

/// # Panics
/// Panics if a preparation records a separation that nothing proves or creates anything
/// before the refusal, or if the record of a loop with a lock is refused.
/// ´test:integration:windows-signin-home-records-no-unproven-entry-service´
#[test]
fn windows_signin_home_records_no_unproven_entry_service() {
    let declare = |fixture: &Fixture, boundary: &str| {
        fixture.write(
            ".config/loops/registry.toml",
            &format!(
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{name = 'alpha', boundary = '{boundary}', launch = 'work/alpha', session = 'fixture-session'}}]\n"
            ),
        );
    };
    let fixture = Fixture::new();
    declare(&fixture, "entry-service");
    let before = names(fixture.root.path());
    for words in [&[][..], &["--reconcile", "--dry-run"]] {
        let output = fixture
            .command("prepare-signin-home", words)
            .output()
            .expect("preparation");
        assert_refused(
            &output,
            2,
            "identity-strength-insufficient: prepare-signin-home requires proof that an entry service issues the marker of its loop; loop alpha declares entry-service",
        );
        assert_eq!(names(fixture.root.path()), before);
        assert_eq!(names(&fixture.path(".config/loops")), ["registry.toml"]);
        assert_eq!(
            names(&fixture.path(".local/share")),
            ["orchestration-instance"]
        );
    }

    declare(&fixture, "lock");
    assert!(fixture.prepare().status.success());
    let record = fs::read_to_string(fixture.record()).expect("record");
    assert!(
        record.contains("\nLOOP_BOUNDARY=lock\nLOOP_HOME="),
        "{record}"
    );
}

/// # Panics
/// Panics if a charter copy that differs is accepted or replaced.
/// ´test:integration:windows-signin-home-reports-an-outdated-charter-copy´
#[test]
fn windows_signin_home_reports_an_outdated_charter_copy() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    let copy = fixture.home().join("AGENTS.md");
    let before = fs::read(&copy).expect("copy");
    fixture.write(
        ".local/share/orchestration-instance/docs/tools/worker-charter.md",
        "next worker charter\n",
    );
    assert_eq!(
        fixture.check().1["missing"],
        json!(["sign-in", "charter-outdated"])
    );
    assert_refused(&fixture.prepare(), 2, "codex-charter-outdated: ");
    assert_eq!(fs::read(&copy).expect("retained copy"), before);
    fs::write(&copy, "next worker charter\n").expect("current copy");
    assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
    fs::remove_file(&copy).expect("removed copy");
    assert_eq!(
        fixture.check().1["missing"],
        json!(["sign-in", "AGENTS.md"])
    );
}

/// # Panics
/// Panics if a junction passes for a file or a folder of the home, or anything is
/// written through one.
/// ´test:integration:windows-signin-home-refuses-junctions´
#[test]
fn windows_signin_home_refuses_junctions() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    let outside = fixture.path("outside");
    fs::create_dir(&outside).expect("outside folder");
    for (name, finding) in [
        ("AGENTS.md", "AGENTS.md-access: "),
        ("ssh_config", "ssh_config-access: "),
    ] {
        let path = fixture.home().join(name);
        let bytes = fs::read(&path).expect("home file");
        fs::remove_file(&path).expect("removed file");
        junction(&path, &outside);
        let (status, report) = fixture.check();
        assert_eq!(status, Some(1));
        let missing = report["missing"].as_array().expect("findings");
        assert!(
            missing
                .iter()
                .any(|item| item.as_str().is_some_and(|text| text.starts_with(finding))),
            "{report}"
        );
        fs::remove_dir(&path).expect("removed junction");
        fs::write(&path, bytes).expect("restored file");
    }

    let other = Fixture::new();
    let target = other.path("outside");
    fs::create_dir(&target).expect("outside folder");
    junction(&other.path(".config/loops/alpha"), &target);
    assert_refused(&other.prepare(), 2, "sign-in-home-path: ");
    assert_eq!(names(&target), Vec::<String>::new());
}

/// # Panics
/// Panics if two simultaneous preparations both report success or leave a part behind.
/// ´test:integration:windows-signin-home-has-one-winner´
#[test]
fn windows_signin_home_has_one_winner() {
    let fixture = Fixture::new();
    let children = [(); 2].map(|()| {
        fixture
            .command("prepare-signin-home", &[])
            .spawn()
            .expect("preparation")
    });
    let outputs = children.map(|child| child.wait_with_output().expect("finished preparation"));
    let winners = outputs.iter().filter(|output| output.status.success());
    assert_eq!(winners.count(), 1, "{outputs:?}");
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
    assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
}

/// # Panics
/// Panics if an interrupted preparation leaves a home, a part of one or a record.
/// ´test:integration:windows-signin-home-failure-leaves-no-half-home´
#[cfg(debug_assertions)]
#[test]
fn windows_signin_home_failure_leaves_no_half_home() {
    let fixture = Fixture::new();
    let output = fixture
        .command("prepare-signin-home", &[])
        .env("SUPERLOOP_SIGNIN_TEST_CREATE_FAILURE", "1")
        .output()
        .expect("preparation");
    assert_refused(&output, 2, "injected creation failure");
    assert!(!fixture.home().exists());
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
    assert!(!fixture.record().exists());
    assert!(fixture.prepare().status.success());
}

/// # Panics
/// Panics if a present sign-in is bound, copied or silently left out.
/// ´test:integration:windows-signin-home-reports-an-unbound-sign-in´
#[test]
fn windows_signin_home_reports_an_unbound_sign_in() {
    let fixture = Fixture::new();
    fixture.sign_in(&private(), &private());
    let source = fixture.path(".config/loops/alpha/lanes/codex/auth.json");
    for _ in 0..2 {
        let output = fixture.prepare();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).expect("report");
        let named = text
            .trim_end()
            .strip_prefix("CODEX-HOME alpha INCOMPLETE missing=sign-in sign-in-unbound=")
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(Path::new(named), source);
        assert!(fixture.record().exists());
        for (name, (bytes, _)) in contents(&fixture.home()) {
            assert_ne!(name, "auth.json");
            assert!(!bytes.windows(SECRET.len()).any(|part| part == SECRET));
        }
        assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
    }
    fs::write(fixture.home().join("auth.json"), "independent credential").expect("credential");
    assert_refused(&fixture.prepare(), 2, "sign-in-link-conflict: ");
    assert_eq!(fixture.check().1["missing"], json!(["sign-in-link"]));
    assert_eq!(
        fs::read(fixture.home().join("auth.json")).expect("retained credential"),
        b"independent credential"
    );
}

/// # Panics
/// Panics if a home that another account can read passes the check or is prepared again.
/// ´test:integration:windows-signin-home-refuses-a-shared-home´
#[test]
fn windows_signin_home_refuses_a_shared_home() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    let home = Dir::open_root_with(&fixture.home(), Access::Manage).expect("managed home");
    apply(home.as_handle(), &shared()).expect("rule with a reader");
    drop(home);
    let before = contents(&fixture.home());
    let (status, report) = fixture.check();
    assert_eq!(status, Some(1), "{report}");
    let missing = report["missing"].as_array().expect("findings");
    assert_eq!(missing.len(), 2, "{report}");
    assert!(
        missing[0]
            .as_str()
            .is_some_and(|text| text.starts_with("home-access: ")),
        "{report}"
    );
    assert_eq!(missing[1], "sign-in");
    assert_refused(&fixture.prepare(), 2, "sign-in-home-access: ");
    assert_eq!(contents(&fixture.home()), before);
}

/// # Panics
/// Panics if a sign-in that another account can read, or that has a second name, counts
/// as safe.
/// ´test:integration:windows-signin-home-refuses-a-shared-sign-in-source´
#[test]
fn windows_signin_home_refuses_a_shared_sign_in_source() {
    for (folder, file, second_name, reason) in [
        (private(), shared(), false, "access-policy-mismatch"),
        (shared(), private(), false, "access-policy-mismatch"),
        (private(), private(), true, "more than one name"),
    ] {
        let place = |fixture: &Fixture| {
            fixture.sign_in(&folder, &file);
            if second_name {
                let auth = fixture.path(".config/loops/alpha/lanes/codex/auth.json");
                fs::hard_link(auth, fixture.path("second")).expect("second name");
            }
        };
        let fixture = Fixture::new();
        place(&fixture);
        let output = fixture.prepare();
        assert_refused(&output, 2, "sign-in-source: ");
        assert_refused(&output, 2, reason);
        assert!(!fixture.home().exists());
        assert_eq!(fixture.leftovers(), Vec::<String>::new());

        let prepared = Fixture::new();
        assert!(prepared.prepare().status.success());
        place(&prepared);
        assert_eq!(
            prepared.check().1["missing"],
            json!(["sign-in", "sign-in-source"])
        );
    }
}

/// # Panics
/// Panics if a link or a folder in place of a sign-in passes for an absent one or
/// creates a home.
/// ´test:integration:windows-signin-home-refuses-a-linked-sign-in-by-its-path´
#[test]
fn windows_signin_home_refuses_a_linked_sign_in_by_its_path() {
    let fixture = Fixture::new();
    let outside = fixture.path("outside");
    fs::create_dir(&outside).expect("outside folder");
    fixture.sign_in(&private(), &private());
    let auth = fixture.path(".config/loops/alpha/lanes/codex/auth.json");
    fs::remove_file(&auth).expect("removed sign-in");
    junction(&auth, &outside);
    assert_refused(&fixture.prepare(), 2, "sign-in-home-path: ");
    fs::remove_dir(&auth).expect("removed junction");
    fs::create_dir(&auth).expect("folder in place of the sign-in");
    assert_refused(&fixture.prepare(), 2, "sign-in-home-path: ");
    assert!(!fixture.home().exists());
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
}

/// # Panics
/// Panics if a form without a Windows sibling does anything but refuse by name.
/// ´test:integration:windows-signin-home-refuses-its-link-forms-by-name´
#[test]
fn windows_signin_home_refuses_its_link_forms_by_name() {
    let fixture = Fixture::new();
    let empty = Fixture {
        root: tempfile::tempdir().expect("empty profile"),
    };
    for profile in [&fixture, &empty] {
        let output = profile
            .claude(&["--move-from", "previous", "--dry-run"])
            .output()
            .expect("refused move");
        let reason = "host-unsupported: prepare-signin-home --backend claude --move-from requires ";
        assert_refused(&output, 2, reason);
        for form in ["--pool-inventory", "--pool-rollback-bound"] {
            let output = profile
                .claude(&[form, "absent", "--dry-run"])
                .output()
                .expect("refused pool form");
            let reason =
                format!("host-unsupported: prepare-signin-home --backend claude {form} requires ");
            assert_refused(&output, 2, &reason);
        }
    }
    for (operand, reason) in [
        (
            "--all",
            "host-unsupported: check-signin-home --backend claude --all requires ",
        ),
        (
            "alpha",
            "claude-home-arguments: use prepare-signin-home --dry-run",
        ),
    ] {
        let output = Command::new(LANE)
            .args(["check-signin-home", "--backend", "claude", operand])
            .env("USERPROFILE", empty.root.path())
            .env("HOME", empty.path("foreign"))
            .stdin(Stdio::null())
            .output()
            .expect("refused check");
        assert_refused(&output, 2, reason);
    }
    assert_eq!(names(empty.root.path()), Vec::<String>::new());
    assert!(!fixture.path(".config/loops/alpha").exists());
    assert!(!fixture.record().exists());
}

/// # Panics
/// Panics if a preview writes, a foreign digest applies, or the applied home is not
/// private, complete and stable.
/// ´test:integration:windows-claude-home-is-applied-only-as-previewed´
#[test]
fn windows_claude_home_is_applied_only_as_previewed() {
    let fixture = Fixture::new();
    let preview = fixture.claude_report(&["--dry-run"]);
    assert_eq!(preview["plan"]["create"], true);
    assert_eq!(preview["changed"], 5);
    assert_eq!(preview["report"]["sign_in"], "absent");
    assert!(!fixture.path(".config/loops/alpha").exists());
    let foreign = "0".repeat(64);
    let output = fixture
        .claude(&["--expect-digest", &foreign])
        .output()
        .expect("foreign digest");
    assert_refused(&output, 2, "claude-home-digest: ");
    assert!(!fixture.path(".config/loops/alpha").exists());

    let preview = fixture.claude_apply();
    assert!(has_finding(&preview, "node-wrapper-unsupported"));
    assert!(has_finding(&preview, "sandbox-effect-unmeasured"));
    let home = fixture.claude_home();
    assert_eq!(
        names(&home),
        [
            "CLAUDE.md",
            "known_hosts.routes",
            "settings.json",
            "ssh_config"
        ]
    );
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
    let held = Dir::open_root(&home).expect("held home");
    verify_exact(held.as_handle(), &private().for_subtree()).expect("private home");
    for name in names(&home) {
        let file = held
            .open_file(Path::new(&name), Access::Read)
            .expect("home file");
        verify_exact(file.as_handle(), &private()).expect("private file");
    }
    drop(held);
    let read = |name: &str| fs::read_to_string(home.join(name)).expect("home text");
    assert_eq!(read("CLAUDE.md"), "published worker charter\n");
    let ssh = read("ssh_config");
    assert!(ssh.contains("  IdentityFile C:/fictional/key\n"), "{ssh}");
    assert!(ssh.contains("/claude/known_hosts.routes"), "{ssh}");
    assert!(!ssh.contains('\\'), "{ssh}");
    let settings: Value = serde_json::from_str(&read("settings.json")).expect("settings");
    assert_eq!(settings["permissions"]["allow"], json!([]));
    assert_eq!(settings["sandbox"]["excludedCommands"], json!([]));
    assert_eq!(settings["sandbox"]["failIfUnavailable"], true);

    let before = contents(&home);
    assert_eq!(fixture.claude_apply()["changed"], 0);
    assert_eq!(contents(&home), before);
}

/// # Panics
/// Panics if a changed input passes an old digest, owner text is lost, or an outdated
/// charter copy stays after its preview was applied.
/// ´test:integration:windows-claude-home-update-keeps-owner-text´
#[test]
fn windows_claude_home_update_keeps_owner_text() {
    let fixture = Fixture::new();
    fixture.claude_apply();
    let home = fixture.claude_home();
    fs::write(home.join(".credentials.json"), SECRET).expect("sign-in");
    fs::write(
        home.join("settings.json"),
        r#"{"owner":"kept","sandbox":{"enabled":true}}"#,
    )
    .expect("owner settings");
    let ssh = fs::read_to_string(home.join("ssh_config")).expect("ssh");
    let ssh = ssh.replace("192.0.2.1", "192.0.2.9") + "Host other\n  User owner\n";
    fs::write(home.join("ssh_config"), ssh).expect("owner stanza");
    let old = fixture.claude_report(&["--dry-run"]);
    fixture.write(
        ".local/share/orchestration-instance/docs/tools/worker-charter.md",
        "next worker charter\n",
    );
    let before = contents(&home);
    let output = fixture
        .claude(&["--expect-digest", digest(&old)])
        .output()
        .expect("old digest");
    assert_refused(&output, 2, "claude-home-digest: ");
    assert_eq!(contents(&home), before);

    let preview = fixture.claude_apply();
    assert_eq!(preview["changed"], 3);
    assert!(has_finding(&preview, "charter-outdated"));
    assert_eq!(
        preview["report"]["credential_metadata"],
        json!({"kind":"file"})
    );
    let secret = std::str::from_utf8(SECRET).expect("text");
    assert!(!preview.to_string().contains(secret));
    let read = |name: &str| fs::read_to_string(home.join(name)).expect("home text");
    assert_eq!(read("CLAUDE.md"), "next worker charter\n");
    let ssh = read("ssh_config");
    assert!(ssh.contains("  HostName 192.0.2.1\n"), "{ssh}");
    assert!(ssh.ends_with("Host other\n  User owner\n"), "{ssh}");
    let settings: Value = serde_json::from_str(&read("settings.json")).expect("settings");
    assert_eq!(settings["owner"], "kept");
    assert_eq!(settings["sandbox"]["failIfUnavailable"], true);
    assert_eq!(preview["plan"]["rules"]["removed"], 0);
    assert_eq!(
        settings["permissions"]["deny"],
        preview["plan"]["rules"]["lists"]["/permissions/deny"]["entries"]
    );
    assert_eq!(
        settings["sandbox"]["filesystem"]["allowRead"],
        json!(["~/.config/loops/alpha/claude"])
    );
    assert_eq!(
        contents(&home)[".credentials.json"],
        before[".credentials.json"]
    );

    fs::write(
        home.join("settings.json"),
        r#"{"sandbox":{"enabled":true,"failIfUnavailable":false}}"#,
    )
    .expect("open settings");
    let output = fixture.claude(&["--dry-run"]).output().expect("preview");
    assert_refused(&output, 2, "sandbox.failIfUnavailable must be true");
}

/// # Panics
/// Panics if a link, a further reader, a previous home or another preparation is
/// overlooked, or a refusal changes the home.
/// ´test:integration:windows-claude-home-refuses-links-readers-and-a-second-preparation´
#[test]
fn windows_claude_home_refuses_links_readers_and_a_second_preparation() {
    let fixture = Fixture::new();
    let refused = |reason: &str| {
        let output = fixture.claude(&["--dry-run"]).output().expect("preview");
        assert_refused(&output, 2, reason);
    };
    let output = fixture
        .claude(&["--reconcile", "--dry-run"])
        .output()
        .expect("absent home");
    assert_refused(&output, 2, "claude-home-absent");
    fixture.claude_apply();
    let home = fixture.claude_home();
    let before = contents(&home);

    let outside = fixture.path("outside");
    fs::create_dir(&outside).expect("outside folder");
    let settings = home.join("settings.json");
    let bytes = fs::read(&settings).expect("settings");
    fs::remove_file(&settings).expect("removed settings");
    junction(&settings, &outside);
    refused("sign-in-home-file: settings.json: ");
    fs::remove_dir(&settings).expect("removed junction");
    fs::write(&settings, bytes).expect("restored settings");

    let previous = fixture.path(".claude-alpha");
    fs::create_dir(&previous).expect("previous home");
    refused("claude-home-previous-layout: ");
    fs::remove_dir(&previous).expect("removed previous home");

    let folder = Dir::open_root(&fixture.path(".config/loops/alpha")).expect("loop folder");
    let lock = FileLock::try_acquire(
        &folder,
        OsStr::new(".signin-home.lock"),
        LockMode::Exclusive,
    )
    .expect("held lock");
    refused("sign-in-home-locked: ");
    drop(lock);

    let managed = Dir::open_root_with(&home, Access::Manage).expect("managed home");
    apply(managed.as_handle(), &shared()).expect("rule with a reader");
    drop(managed);
    refused("sign-in-home-access: ");
    for (name, (bytes, _)) in contents(&home) {
        assert_eq!(bytes, before[&name].0, "{name}");
    }

    let other = Fixture::new();
    fs::create_dir_all(other.path(".config/loops/alpha")).expect("loop folder");
    let target = other.path("outside");
    fs::create_dir(&target).expect("outside folder");
    junction(&other.claude_home(), &target);
    let output = other.claude(&["--dry-run"]).output().expect("linked home");
    assert_refused(&output, 2, "sign-in-home-path: ");
    assert_eq!(names(&target), Vec::<String>::new());
}

/// # Panics
/// Panics if an interrupted creation leaves a Claude home or a part of one.
/// ´test:integration:windows-claude-home-failure-leaves-no-half-home´
#[cfg(debug_assertions)]
#[test]
fn windows_claude_home_failure_leaves_no_half_home() {
    let fixture = Fixture::new();
    let preview = fixture.claude_report(&["--dry-run"]);
    let output = fixture
        .claude(&["--expect-digest", digest(&preview)])
        .env("SUPERLOOP_SIGNIN_TEST_CREATE_FAILURE", "1")
        .output()
        .expect("interrupted preparation");
    assert_refused(&output, 2, "injected creation failure");
    assert!(!fixture.claude_home().exists());
    assert_eq!(fixture.leftovers(), Vec::<String>::new());
    fixture.claude_apply();
}

/// # Panics
/// Panics if a reconciliation loses an owner line, leaves an endpoint or the charter
/// behind, or changes anything when it is repeated.
/// ´test:integration:windows-signin-home-reconciles-once-and-then-changes-nothing´
#[test]
fn windows_signin_home_reconciles_once_and_then_changes_nothing() {
    const OWNER: &str = "Host personal\n\tHostName personal.invalid\n# personal trailing\n";
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    let home = fixture.home();
    let ssh = home.join("ssh_config");
    let text = fs::read_to_string(&ssh).expect("SSH configuration");
    fs::write(&ssh, text + OWNER).expect("owner stanza");
    fixture.move_node();
    fixture.write(
        ".local/share/orchestration-instance/docs/tools/worker-charter.md",
        "next worker charter\n",
    );
    let before = contents(&home);
    let preview = fixture.preview("--reconcile");
    assert_eq!(preview["changed"], 3, "{preview}");
    assert_eq!(preview["plan"]["observations"], json!(["no-claude-home"]));
    let copy = &preview["plan"]["files"][2];
    assert_eq!(copy["before"], "published worker charter\n");
    assert_eq!(copy["after"], "next worker charter\n");
    let other = "0".repeat(64);
    let refused = fixture
        .upkeep("--reconcile", Some(&other), &[])
        .output()
        .expect("other digest");
    assert_refused(&refused, 2, "reconcile digest mismatch");
    assert_eq!(contents(&home), before);

    assert_eq!(fixture.apply("--reconcile", &preview)["replaced"], 3);
    let text = fs::read_to_string(&ssh).expect("SSH configuration");
    assert!(
        text.contains("  Port 2222\n") && text.ends_with(OWNER),
        "{text}"
    );
    assert_eq!(
        fs::read(home.join("AGENTS.md")).expect("copy"),
        b"next worker charter\n"
    );
    assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
    let held = Dir::open_root(&home).expect("held home");
    for name in names(&home) {
        let file = held
            .open_file(Path::new(&name), Access::Read)
            .expect("home file");
        verify_exact(file.as_handle(), &private()).expect("private file");
    }
    drop(held);

    let after = contents(&home);
    let repeated = fixture.preview("--reconcile");
    assert_eq!(repeated["changed"], 0, "{repeated}");
    assert_eq!(fixture.apply("--reconcile", &repeated)["replaced"], 0);
    assert_eq!(contents(&home), after);
}

/// # Panics
/// Panics if a present Claude home is left out, loses an owner line or is accepted with
/// a foreign reader or without its configuration.
/// ´test:integration:windows-signin-home-reconciles-a-present-claude-home´
#[test]
fn windows_signin_home_reconciles_a_present_claude_home() {
    const OWNER: &str = "Host personal\n  HostName personal.invalid\n";
    for (rule, configured, reason) in [
        (private(), true, None),
        (private(), false, Some("reconcile requires ")),
        (shared(), true, Some("access-policy-mismatch")),
    ] {
        let fixture = Fixture::new();
        assert!(fixture.prepare().status.success());
        let ssh = fixture
            .place_claude_home(&rule, configured.then_some(OWNER))
            .join("ssh_config");
        if let Some(reason) = reason {
            let output = fixture
                .upkeep("--reconcile", None, &[])
                .output()
                .expect("refused reconciliation");
            assert_refused(&output, 2, reason);
            continue;
        }
        let preview = fixture.preview("--reconcile");
        assert_eq!(preview["changed"], 1, "{preview}");
        assert_eq!(preview["plan"]["observations"], json!([]));
        fixture.apply("--reconcile", &preview);
        let text = fs::read_to_string(&ssh).expect("Claude configuration");
        assert!(text.starts_with(OWNER), "{text}");
        assert!(text.contains("Host node-a-worker\n  HostName 192.0.2.1\n"));
        assert!(text.contains("/claude/known_hosts.routes"), "{text}");
        assert_eq!(fixture.preview("--reconcile")["changed"], 0);
    }
}

/// # Panics
/// Panics if a node without an active row stays in a home, an owner line is lost, the
/// loop record is left out of the plan or a preview applies to a changed home.
/// ´test:integration:windows-signin-home-removes-an-inactive-node-and-writes-the-record´
#[test]
fn windows_signin_home_removes_an_inactive_node_and_writes_the_record() {
    const OWNER: &str = "Host personal\n  HostName personal.invalid\n# personal trailing\n";
    let fixture = Fixture::new();
    fixture.edit_nodes(|source| {
        let row = source.lines().last().expect("node row");
        let other = row
            .replace("node-a", "node-b")
            .replace("192.0.2.1", "192.0.2.2");
        format!("{source}{other}\n")
    });
    assert!(fixture.prepare().status.success());
    let home = fixture.home();
    let ssh = home.join("ssh_config");
    let text = fs::read_to_string(&ssh).expect("SSH configuration");
    assert!(text.contains("Host node-b-worker\n"), "{text}");
    let text = text.replacen("Host node-a-worker", "# owner note\nHost node-a-worker", 1);
    fs::write(&ssh, text + OWNER).expect("owner lines");
    let claude = fixture.place_claude_home(
        &private(),
        Some(&format!(
            "Host node-a-worker\n  HostName 192.0.2.1\nHost node-b-worker\n  HostName 192.0.2.2\n{OWNER}"
        )),
    );
    fixture.edit_nodes(|source| source.replace("|node-b|active|", "|node-b|retired|"));
    let record = fs::read(fixture.record()).expect("record");
    fs::remove_file(fixture.record()).expect("removed record");

    let preview = fixture.preview("--reconcile");
    assert_eq!(preview["changed"], 4, "{preview}");
    assert_eq!(preview["plan"]["nodes"], json!(["node-a"]));
    assert_eq!(
        preview["plan"]["ssh"],
        json!({"removed_stanzas": ["node-b-worker"], "retained_foreign_stanzas": ["personal"], "retained_leading_comment_lines": 1})
    );
    let planned = &preview["plan"]["files"][4];
    assert_eq!(planned["action"], "write", "{preview}");
    assert_eq!(planned["after"].as_str().map(str::as_bytes), Some(&*record));
    assert!(!fixture.record().exists(), "the preview writes no record");

    let pins = home.join("known_hosts.routes");
    let planned = fs::read(&pins).expect("pins");
    fs::write(&pins, "changed after preview\n").expect("changed input");
    let before = (contents(&home), contents(&claude));
    let refused = fixture
        .upkeep("--reconcile", preview["digest"].as_str(), &[])
        .output()
        .expect("outdated preview");
    assert_refused(&refused, 2, "reconcile digest mismatch");
    assert_eq!((contents(&home), contents(&claude)), before);
    assert!(!fixture.record().exists(), "the refusal writes no record");

    fs::write(&pins, planned).expect("planned input");
    assert_eq!(fixture.apply("--reconcile", &preview)["replaced"], 4);
    assert_eq!(fs::read(fixture.record()).expect("record"), record);
    for path in [ssh, claude.join("ssh_config")] {
        let text = fs::read_to_string(path).expect("SSH configuration");
        assert!(!text.contains("node-b"), "{text}");
        assert!(text.contains("Host node-a-worker\n"), "{text}");
        assert!(text.ends_with(OWNER), "{text}");
    }
    assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
    assert_eq!(fixture.preview("--reconcile")["changed"], 0);
}

/// # Panics
/// Panics if a Claude home whose path OpenSSH reads differently is reconciled.
/// ´test:integration:windows-signin-home-refuses-a-claude-home-that-ssh-cannot-name´
#[test]
fn windows_signin_home_refuses_a_claude_home_that_ssh_cannot_name() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    let before = contents(&fixture.home());
    for name in ["${USERNAME}", "clau#de", "clau\u{a0}de"] {
        let output = fixture
            .upkeep("--reconcile", None, &["--claude-home"])
            .arg(fixture.path("other").join(name))
            .output()
            .expect("refused reconciliation");
        assert_refused(&output, 2, "name-not-representable: ");
    }
    assert_eq!(contents(&fixture.home()), before);
}

/// # Panics
/// Panics if a reconciliation exchanges the worker key that the home names.
/// ´test:integration:windows-signin-home-reconcile-keeps-the-named-key´
#[test]
fn windows_signin_home_reconcile_keeps_the_named_key() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    fixture.write("other", "synthetic key\n");
    let ssh = fixture.home().join("ssh_config");
    let text = fs::read_to_string(&ssh).expect("SSH configuration");
    let other = text.replace("/key\n", "/other\n");
    assert_ne!(other, text);
    fs::write(&ssh, other).expect("other key");
    let before = contents(&fixture.home());
    let output = fixture
        .upkeep("--reconcile", None, &[])
        .output()
        .expect("refused reconciliation");
    assert_refused(&output, 2, "reconcile-key: ");
    assert_eq!(contents(&fixture.home()), before);
}

/// # Panics
/// Panics if a run that ended between two files passes unnoticed or cannot be finished.
/// ´test:integration:windows-signin-home-names-an-interrupted-reconciliation´
#[cfg(debug_assertions)]
#[test]
fn windows_signin_home_names_an_interrupted_reconciliation() {
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    fixture.move_node();
    let preview = fixture.preview("--reconcile");
    assert_eq!(preview["changed"], 2, "{preview}");
    let ended = fixture
        .upkeep("--reconcile", preview["digest"].as_str(), &[])
        .env("SUPERLOOP_SIGNIN_TEST_KILL_AFTER_RENAME", "1")
        .output()
        .expect("ended reconciliation");
    assert!(
        !ended.status.success() && ended.stdout.is_empty(),
        "{ended:?}"
    );
    let staged = names(&fixture.home())
        .into_iter()
        .filter(|name| name.starts_with(".signin-upkeep."))
        .collect::<Vec<_>>();
    assert_eq!(staged.len(), 1, "{staged:?}");
    for form in ["--reconcile", "--repair"] {
        let output = fixture
            .upkeep(form, None, &[])
            .output()
            .expect("refused preview");
        assert_refused(&output, 2, "unfinished upkeep files");
        assert_refused(&output, 2, &staged[0]);
    }
    fs::remove_file(fixture.home().join(&staged[0])).expect("removed remainder");
    let preview = fixture.preview("--reconcile");
    assert_eq!(preview["changed"], 1, "{preview}");
    fixture.apply("--reconcile", &preview);
    assert_eq!(fixture.check().1["missing"], json!(["sign-in"]));
}

/// # Panics
/// Panics if a repair changes an owner line, omits a missing part, replaces a charter
/// copy that differs, changes anything when it is repeated or finds another key than the
/// named one.
/// ´test:integration:windows-signin-home-repairs-missing-parts-and-keeps-owner-lines´
#[test]
fn windows_signin_home_repairs_missing_parts_and_keeps_owner_lines() {
    const OWNER: &str = "model = \"owner-model\"\n# owner comment\n";
    let fixture = Fixture::new();
    assert!(fixture.prepare().status.success());
    fixture.key(&private());
    let home = fixture.home();
    for name in ["AGENTS.md", "known_hosts.routes"] {
        fs::remove_file(home.join(name)).expect("removed part");
    }
    fs::write(home.join("config.toml"), OWNER).expect("owner configuration");
    let preview = fixture.preview("--repair");
    assert_eq!(preview["changed"], 3, "{preview}");
    assert_eq!(preview["missing"], json!(["sign-in"]));
    assert_eq!(preview["plan"]["key"]["content_read"], false);
    assert_eq!(fixture.apply("--repair", &preview)["changed"], 3);
    let config = fs::read_to_string(home.join("config.toml")).expect("configuration");
    assert!(config.starts_with(OWNER), "{config}");
    assert!(config.contains("trust_level = \"trusted\"\n"), "{config}");
    let missing = fixture.check().1["missing"].clone();
    // The repair skips the comment line of the generated configuration, as on Unix.
    assert_eq!(missing, json!(["sign-in", "config-roots-comment"]));
    let after = contents(&home);
    let repeated = fixture.preview("--repair");
    assert_eq!(repeated["changed"], 0, "{repeated}");
    let inferred = report(&mut fixture.keyless("prepare-signin-home", &["--repair", "--dry-run"]));
    assert_eq!(inferred, repeated);
    fixture.apply("--repair", &repeated);
    assert_eq!(contents(&home), after);

    fs::write(home.join("AGENTS.md"), "owner instructions\n").expect("owner instructions");
    let output = fixture
        .upkeep("--repair", None, &[])
        .output()
        .expect("refused repair");
    assert_refused(&output, 2, "codex-repair-copy-conflict: ");
    assert_eq!(
        fs::read(home.join("AGENTS.md")).expect("retained instructions"),
        b"owner instructions\n"
    );
}

/// # Panics
/// Panics if a worker key that another account can read, or that has a second name,
/// passes the repair.
/// ´test:integration:windows-signin-home-repair-refuses-an-exposed-key´
#[test]
fn windows_signin_home_repair_refuses_an_exposed_key() {
    for (rule, second_name, reason) in [
        (private(), false, None),
        (shared(), false, Some("access-policy-mismatch")),
        (private(), true, Some("more than one name")),
    ] {
        let fixture = Fixture::new();
        assert!(fixture.prepare().status.success());
        fixture.key(&rule);
        if second_name {
            fs::hard_link(fixture.path("key"), fixture.path("second")).expect("second name");
        }
        let output = fixture
            .upkeep("--repair", None, &[])
            .output()
            .expect("repair preview");
        match reason {
            None => assert!(output.status.success(), "{output:?}"),
            Some(reason) => {
                assert_refused(&output, 2, "codex-repair-key: ");
                assert_refused(&output, 2, reason);
            }
        }
    }
}

/// # Panics
/// Panics if any form copies a sign-in or a worker key into a home, prints one, or
/// replaces a sign-in that is already there.
/// ´test:integration:windows-signin-home-upkeep-copies-no-credential´
#[test]
fn windows_signin_home_upkeep_copies_no_credential() {
    let fixture = Fixture::new();
    fixture.key(&private());
    fixture.sign_in(&private(), &private());
    let auth = fixture.path(".config/loops/alpha/lanes/codex/auth.json");
    let charters = [auth.clone(), fixture.path("key"), fixture.path("alias")];
    for (form, prepared) in [("", false), ("--reconcile", true), ("--repair", true)] {
        if prepared && !fixture.home().exists() {
            assert!(fixture.prepare().status.success());
        }
        let before = contents(&fixture.home());
        for charter in &charters {
            let alias = charter.ends_with("alias");
            if alias {
                fs::hard_link(&auth, charter).expect("second name of the sign-in");
            }
            let mut command = if prepared {
                fixture.upkeep(form, None, &[])
            } else {
                fixture.command("prepare-signin-home", &[])
            };
            let output = command
                .arg("--charter")
                .arg(charter)
                .output()
                .expect("refused charter");
            assert_refused(&output, 2, "is a credential");
            if alias {
                fs::remove_file(charter).expect("removed name");
            }
        }
        assert_eq!(contents(&fixture.home()), before, "{form}");
    }

    let preview = fixture.preview("--repair");
    assert_eq!(preview["changed"], 0, "{preview}");
    fixture.apply("--repair", &preview);
    assert!(!fixture.home().join("auth.json").exists());
    fs::write(fixture.home().join("auth.json"), "independent credential").expect("credential");
    let output = fixture
        .upkeep("--repair", None, &[])
        .output()
        .expect("refused repair");
    assert_refused(&output, 2, "sign-in-link-conflict: ");

    let claude = fixture.place_claude_home(&private(), Some("Host personal\n"));
    let sign_in = claude.join(".credentials.json");
    fs::write(&sign_in, "independent credential").expect("Claude credential");
    let before = contents(&fixture.home());
    for charter in [fixture.home().join("auth.json"), sign_in] {
        let output = fixture
            .upkeep("--reconcile", None, &["--charter"])
            .arg(charter)
            .output()
            .expect("refused charter");
        assert_refused(&output, 2, "is a credential");
    }
    assert_eq!(contents(&fixture.home()), before);
}
