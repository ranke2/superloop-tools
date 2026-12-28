//! Digest-bound reconciliation and repair of an existing Codex home on Windows.
//!
//! A home holds no link, so the charter is a file like the others and the worker key is
//! named at its place outside the home. Every new file is written beside its target
//! before the first one is replaced: an ended run leaves the rest under names that the
//! next run reports.

use super::claude_fs::{
    Directory, current_owner, hold, publish_unchanged, read, trusted, verify_private,
};
use super::windows::copied_charter;
use super::{Node, Result, Settings, bind_auth, canonical_key};
use crate::build::hex_digest;
use crate::held::{DRIVEN_HOLD_LIMIT, within_hold_limit};
use crate::host_refusal::{detail, refused};
use crate::pinned::hold_trusted;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use superloop_cli_common::platform::access::AccessPolicy;
use superloop_cli_common::platform::dir::{Access, Dir, Kind, identity, link_count};
use superloop_cli_common::platform::publish::{PublishError, stage};

/// The start of every staged name. A remaining one marks an interrupted run.
const STAGED: &str = ".signin-upkeep.";

/// A private home that is held and carries no trace of an interrupted run.
struct Home {
    path: PathBuf,
    held: Dir,
}

impl Home {
    fn open(owner: &Path, path: &Path) -> Result<Self> {
        let held = hold(owner, path, false)?;
        verify_private(held.as_handle())?;
        let mut staged = held
            .read_dir()
            .map_err(|error| detail(&error))?
            .into_iter()
            .filter(|entry| entry.name.to_string_lossy().starts_with(STAGED))
            .map(|entry| path.join(entry.name).display().to_string())
            .collect::<Vec<_>>();
        if !staged.is_empty() {
            staged.sort_unstable();
            return Err(format!(
                "unfinished upkeep files; inspect and remove before preview: {}",
                staged.join(", ")
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            held,
        })
    }

    fn text(&self, name: &str) -> Result<Option<String>> {
        text(&self.held, name)
    }

    /// The change of one file, with `details` beside its report.
    fn change(
        &self,
        name: &'static str,
        before: Option<String>,
        after: String,
        details: Value,
    ) -> Change<'_> {
        Change {
            home: self,
            name,
            before: before.map(String::into_bytes),
            after: after.into_bytes(),
            details,
        }
    }

    /// The charter copy. An existing copy that differs is replaced only on request,
    /// because its content can be the owner's own.
    fn charter(&self, settings: &Settings, replace: bool) -> Result<Change<'_>> {
        let change = Change {
            home: self,
            name: "AGENTS.md",
            before: read(&self.held, "AGENTS.md")?,
            after: copied_charter(settings)?,
            details: json!({"copy_of": settings.charter}),
        };
        if !replace && change.action() == "replace" {
            return Err(format!(
                "codex-repair-copy-conflict: {} is no copy of {}; --reconcile replaces it",
                self.path.join(change.name).display(),
                settings.charter.display()
            ));
        }
        Ok(change)
    }
}

fn text(home: &Dir, name: &str) -> Result<Option<String>> {
    read(home, name)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|error| format!("sign-in-home-file: {name}: {error}"))
}

/// One file of a home, as it is and as it is to be.
struct Change<'a> {
    home: &'a Home,
    name: &'static str,
    before: Option<Vec<u8>>,
    after: Vec<u8>,
    details: Value,
}

impl Change<'_> {
    fn action(&self) -> &'static str {
        match &self.before {
            None => "write",
            Some(before) if *before == self.after => "unchanged",
            Some(_) => "replace",
        }
    }

    fn changed(&self) -> bool {
        self.action() != "unchanged"
    }

    /// The report carries both contents, so that a replacement loses nothing unseen.
    /// Content without a UTF-8 text is named by its digest alone.
    fn report(&self) -> Value {
        let text = |bytes: &[u8]| std::str::from_utf8(bytes).ok().map(str::to_owned);
        let mut report = json!({
            "path": self.home.path.join(self.name),
            "access": "owner-only",
            "action": self.action(),
            "before": self.before.as_deref().and_then(text),
            "before_sha256": self.before.as_deref().map(hex_digest),
            "after": text(&self.after),
            "after_sha256": hex_digest(&self.after),
        });
        if let (Some(report), Some(details)) = (report.as_object_mut(), self.details.as_object()) {
            report.extend(details.clone());
        }
        report
    }
}

/// Admit one upkeep of these homes at a time, by the lock that a preparation takes in
/// the folder above a home.
fn lock(settings: &Settings, homes: &[&Path]) -> Result<Vec<Directory>> {
    homes
        .iter()
        .map(|home| home.parent().ok_or("home parent missing"))
        .collect::<std::result::Result<BTreeSet<_>, _>>()?
        .into_iter()
        .map(|folder| Directory::open(&settings.owner, folder, false))
        .collect()
}

/// Write every new file beside its target, compare all inputs again and then publish the
/// loop record and the files in the given order. A failure removes what was not published.
///
/// Another preparation can wait for the caller's lock, so all files share one limit for
/// the wait while a target is held. Each file is compared again before each attempt.
fn apply(settings: &Settings, changes: &[Change<'_>]) -> Result<()> {
    let rule = AccessPolicy::owner_only(current_owner()?);
    let mut staged = Vec::new();
    let result = within_hold_limit(DRIVEN_HOLD_LIMIT, || {
        for (index, change) in changes.iter().enumerate() {
            if !change.changed() {
                continue;
            }
            let name = OsString::from(format!("{STAGED}{}-{index}", std::process::id()));
            stage(&change.home.held, &name, &change.after, &rule)
                .map_err(|error| format!("sign-in-stage: {}: {}", change.name, detail(&error)))?;
            staged.push((change, name));
        }
        for change in changes {
            if read(&change.home.held, change.name)? != change.before {
                return Err(format!(
                    "{} changed while planning; repeat --dry-run",
                    change.home.path.join(change.name).display()
                ));
            }
        }
        if let Some(record) = &settings.record {
            record.write(&settings.owner)?;
        }
        for (published, (change, name)) in staged.iter().enumerate() {
            publish_unchanged(
                &change.home.held,
                name,
                OsStr::new(change.name),
                change.before.as_deref(),
            )
            .map_err(|error| {
                let reason = match error {
                    PublishError::Changed => "changed while planning".into(),
                    error => detail(&error),
                };
                format!(
                    "sign-in-home-publication: {}: {reason}; {published} of {} files were published before it, repeat --dry-run",
                    change.home.path.join(change.name).display(),
                    staged.len()
                )
            })?;
            #[cfg(debug_assertions)]
            if std::env::var_os("SUPERLOOP_SIGNIN_TEST_KILL_AFTER_RENAME").is_some() {
                std::process::abort();
            }
        }
        Ok(())
    });
    if result.is_err() {
        for (change, name) in &staged {
            // A published name is free already; a leftover is reported by the next run.
            drop(change.home.held.remove(name, Kind::File));
        }
    }
    result
}

/// Print the plan, or apply it when the expected digest names exactly this plan.
fn settle(settings: &Settings, plan: &Value, changes: &[Change<'_>]) -> Result<String> {
    let (form, field) = if settings.repair {
        ("repair", "changed")
    } else {
        ("reconcile", "replaced")
    };
    let digest = hex_digest(plan.to_string().as_bytes());
    let count = changes.iter().filter(|change| change.changed()).count()
        + usize::from(settings.record.is_some());
    let mut report = if settings.dry_run {
        json!({"charter":settings.charter,"plan":plan,"digest":digest,"changed":count})
    } else {
        if settings.digest.to_ascii_lowercase() != digest {
            return Err(format!("{form} digest mismatch; repeat --dry-run"));
        }
        apply(settings, changes)?;
        json!({"charter":settings.charter,"outcome":"applied","digest":digest,(field):count})
    };
    if settings.repair {
        // The Unix form links the sign-in; nothing takes its place in this home.
        report["missing"] = json!(["sign-in"]);
    }
    Ok(report.to_string())
}

fn node_names(settings: &Settings) -> Vec<&str> {
    settings
        .nodes
        .iter()
        .map(|node| node.name.as_str())
        .collect()
}

/// Replace the endpoints in the SSH files of both homes and refresh the charter copy.
///
/// The Codex configuration names the nodes that the next run removes, so it follows the
/// Claude configuration and the pinned host keys. Without a Claude home at the usual place
/// the Codex home is reconciled alone, and the plan says so.
pub(super) fn reconcile(settings: &Settings) -> Result<String> {
    let usual = super::claude_home(&settings.owner, &settings.name);
    let claude_absent = settings.claude_home == usual
        && fs::symlink_metadata(&usual)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let mut paths = vec![settings.home.as_path()];
    if !claude_absent {
        // The SSH file of this home names its own pin file.
        super::windows::check_plain_path(&settings.claude_home)?;
        paths.push(&settings.claude_home);
    }
    let _locks = lock(settings, &paths)?;
    let codex = Home::open(&settings.owner, &settings.home)?;
    let claude = if claude_absent {
        None
    } else {
        Some(Home::open(&settings.owner, &settings.claude_home)?)
    };
    if let Some(claude) = &claude {
        let own = |home: &Home| identity(home.held.as_handle()).map_err(|error| detail(&error));
        if own(claude)? == own(&codex)? {
            return Err("Codex and Claude homes must differ".into());
        }
    }
    let required = |home: &Home| {
        home.text("ssh_config")?.ok_or_else(|| {
            format!(
                "reconcile requires unlinked regular SSH files: {}",
                home.path.join("ssh_config").display()
            )
        })
    };
    let before = required(&codex)?;
    if named_keys(&before, &settings.owner, &settings.nodes)?
        .iter()
        .any(|key| *key != settings.key)
    {
        return Err(format!(
            "reconcile-key: {} names another worker key; repair selects a key with --key",
            settings.home.join("ssh_config").display()
        ));
    }
    let old_nodes = super::reconcile::header_nodes(&before)?;
    let details = super::reconcile::details(&before, settings)?;
    // This rewrite also refuses a key or a Codex home that neither file can name.
    let after = super::repair::ssh(&before, settings)?;
    let mut changes = Vec::new();
    if let Some(claude) = &claude {
        let before = required(claude)?;
        let after = super::reconcile::rewrite(&before, &old_nodes, settings, false)?;
        changes.push(claude.change("ssh_config", Some(before), after, Value::Null));
    }
    changes.push(codex.change(
        "known_hosts.routes",
        codex.text("known_hosts.routes")?,
        crate::routes::known_hosts(&settings.routes),
        Value::Null,
    ));
    changes.push(codex.change("ssh_config", Some(before.clone()), after, Value::Null));
    changes.push(codex.charter(settings, true)?);

    let mut files = changes.iter().map(Change::report).collect::<Vec<_>>();
    files.extend(settings.record.iter().map(super::RegistryRecord::plan));
    let mut observations = Vec::new();
    if settings.nodes.is_empty() {
        observations.push("no-active-routes");
    }
    if claude_absent {
        observations.push("no-claude-home");
    }
    let plan = json!({"charter":settings.charter,"loop":settings.name,"nodes":node_names(settings),
        "files":files,"ssh":details,"observations":observations});
    settle(settings, &plan, &changes)
}

/// Add what a home lacks and keep every line of the owner.
///
/// The key stays where it is and is not read. A sign-in is neither linked nor copied:
/// one inside the home refuses, and the report names the missing part.
#[allow(clippy::needless_pass_by_value)] // the Unix sibling moves the key in its settings
pub(super) fn repair(settings: Settings) -> Result<String> {
    let settings = &settings;
    // An unsupported form refuses before the lock creates its file.
    let place = hold(&settings.owner, &settings.home, false)?
        .current_path()
        .map_err(|error| detail(&error))?;
    if settings.key.starts_with(place) {
        return Err(refused(
            "prepare-signin-home --repair",
            "a worker key outside the home",
        )
        .line());
    }
    let _locks = lock(settings, &[&settings.home])?;
    let home = Home::open(&settings.owner, &settings.home)?;
    bind_auth(settings, &settings.home)?;
    let key = check_key(&settings.key)?;
    let before = home.text("config.toml")?;
    let (after, details) = super::repair::config(before.as_deref().unwrap_or_default(), settings)?;
    let mut changes = vec![
        home.charter(settings, false)?,
        home.change("config.toml", before, after, details),
        // The pin file is published before the strict configuration that names it.
        home.change(
            "known_hosts.routes",
            home.text("known_hosts.routes")?,
            crate::routes::known_hosts(&settings.routes),
            Value::Null,
        ),
    ];
    let before = home.text("ssh_config")?;
    let current = before.as_deref().unwrap_or_default();
    let details = super::reconcile::details(current, settings)?;
    let after = super::repair::ssh(current, settings)?;
    changes.push(home.change("ssh_config", before, after, details));

    let own = identity(home.held.as_handle()).map_err(|error| detail(&error))?;
    let plan = json!({"charter":settings.charter,"loop":settings.name,"nodes":node_names(settings),
        "home":settings.home,"home_identity":own.to_string(),
        "files":changes.iter().map(Change::report).collect::<Vec<_>>(),
        "key":{"path":settings.key,"identity":key,"content_read":false}});
    settle(settings, &plan, &changes)
}

/// Require a worker key that only its owner can reach, and return its identity. The rule
/// takes the place of owner and mode; the content is not read.
fn check_key(key: &Path) -> Result<String> {
    let refusal = |reason: String| format!("codex-repair-key: {}: {reason}", key.display());
    let (Some(folder), Some(name)) = (key.parent(), key.file_name()) else {
        return Err(refusal("path names no file".into()));
    };
    let folder =
        hold_trusted(folder, &trusted()?, Access::Traverse).map_err(|(reached, error)| {
            format!(
                "codex-repair-key: {}: {}",
                reached.display(),
                detail(&error)
            )
        })?;
    let file = folder
        .open_file(Path::new(name), Access::Traverse)
        .map_err(|error| refusal(detail(&error)))?;
    crate::held::verify_private(file.as_handle(), &current_owner()?)
        .map_err(|error| refusal(error.to_string()))?;
    if link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1 {
        return Err(refusal("file has more than one name".into()));
    }
    identity(file.as_handle())
        .map(|identity| identity.to_string())
        .map_err(|error| refusal(detail(&error)))
}

/// The keys that a configuration names for the selected nodes. A key that is absent or
/// that only a link reaches is the empty path.
fn named_keys(source: &str, owner: &Path, nodes: &[Node]) -> Result<BTreeSet<PathBuf>> {
    let mut keys = BTreeSet::new();
    for block in super::reconcile::blocks(source)? {
        let Some((head, options)) = block.split_first() else {
            continue;
        };
        let names = super::reconcile::words(head)?;
        if names.len() != 2
            || !names[0].eq_ignore_ascii_case("host")
            || !nodes
                .iter()
                .any(|node| names[1] == format!("{}-worker", node.name))
        {
            continue;
        }
        for line in options {
            if let [option, value] = super::reconcile::words(line)?.as_slice()
                && option.eq_ignore_ascii_case("identityfile")
            {
                // A doubled percent sign is one; a single one starts a token.
                if value.split("%%").any(|part| part.contains('%')) {
                    return Err(super::refused("key"));
                }
                keys.insert(canonical_key(&value.replace("%%", "%"), owner));
            }
        }
    }
    Ok(keys)
}

/// Take the one key that the home names for its nodes. A configuration that this program
/// did not write may name only a key of the loop.
pub(super) fn existing_key(home: &Path, owner: &Path, nodes: &[Node]) -> Result<PathBuf> {
    let held = hold(owner, home, false)?;
    let source = text(&held, "ssh_config")?.unwrap_or_default();
    let mut keys = named_keys(&source, owner, nodes)?.into_iter();
    let (Some(key), None) = (keys.next(), keys.next()) else {
        return Err(super::refused("key"));
    };
    let place = held.current_path().map_err(|error| detail(&error))?;
    let custody = place.parent().ok_or("key home parent")?.join("lanes/keys");
    if key.starts_with(&place)
        || key.starts_with(custody)
        || super::reconcile::header_nodes(&source).is_ok()
    {
        return Ok(key);
    }
    Err(super::refused("key"))
}

/// Take the key that the caller names. The caller refuses an absent one, and the repair
/// checks its rule.
#[allow(clippy::unnecessary_wraps)] // the Unix sibling inspects the entry here
pub(super) fn explicit_key(value: &str, owner: &Path, _home: &Path) -> Result<PathBuf> {
    Ok(canonical_key(value, owner))
}

#[cfg(test)]
mod tests {
    use super::super::RegistryRecord;
    use super::super::claude_fs::{LOCK_FILE, change_during_a_hold};
    use super::super::repair::tests::fixture;
    use super::{Home, Value, apply, canonical_key, existing_key, repair};
    use crate::held::{holds, within_hold_limit};
    use crate::pinned::fixtures::{file, folder, junction, private};
    use std::path::Path;
    use std::time::Duration;

    fn spelled(path: &Path) -> String {
        crate::routes::option_path(path)
    }

    /// ´test:unit:windows-codex-repair-key-inference-is-bounded´
    #[test]
    fn windows_codex_repair_key_inference_is_bounded() {
        let root = tempfile::tempdir().expect("fixture");
        let owner = root.path();
        let settings = fixture(owner);
        let place = folder(owner, "loop", &private());
        let home = folder(&place, "codex", &private());
        let keys = folder(&folder(&place, "lanes", &private()), "keys", &private());
        let outside = file(owner, "two words 100%", &private(), b"key");
        let custody = file(&keys, "worker", &private(), b"key");
        let inside = file(&home, "worker", &private(), b"key");
        junction(&place.join("link"), &keys);
        let ssh = file(&home, "ssh_config", &private(), b"");
        let header = super::super::header(&settings);
        let infer = |text: String| {
            std::fs::write(&ssh, text).expect("SSH configuration");
            existing_key(&home, owner, &settings.nodes)
        };
        let stanza = |key: &str| format!("Host node-worker\n  IdentityFile {key}\n");
        let resolved = |path: &Path| canonical_key(&path.display().to_string(), owner);

        for key in [&custody, &inside] {
            assert_eq!(infer(stanza(&spelled(key))), Ok(resolved(key)));
        }
        // Only the generated header vouches for a key elsewhere.
        assert!(infer(stanza(&spelled(&outside))).is_err());
        assert_eq!(
            infer(header.clone() + &stanza(&spelled(&outside))),
            Ok(resolved(&outside))
        );
        let link = spelled(&place.join("link").join("worker"));
        for refused in [
            String::new(),
            stanza(&link),
            stanza("%d/worker"),
            header + &stanza("%d/worker"),
            stanza(&spelled(&custody)) + "  IdentityFile " + &spelled(&inside) + "\n",
        ] {
            assert_eq!(
                infer(refused.clone()),
                Err(super::super::refused("key")),
                "{refused}"
            );
        }
    }

    /// ´test:unit:windows-codex-repair-leaves-a-key-inside-the-home´
    #[test]
    fn windows_codex_repair_leaves_a_key_inside_the_home() {
        let root = tempfile::tempdir().expect("fixture");
        let owner = root.path();
        let prepared = |key: &Path| {
            let mut settings = fixture(owner);
            settings.home = owner.join("loop").join("codex");
            settings.key = canonical_key(&key.display().to_string(), owner);
            settings
        };
        file(owner, "worker-charter.md", &private(), b"charter");
        let home = folder(&folder(owner, "loop", &private()), "codex", &private());
        let outside = file(owner, "worker", &private(), b"key");
        let inside = file(&home, "worker", &private(), b"key");
        assert_eq!(
            repair(prepared(&inside)).expect_err("key inside the home"),
            "host-unsupported: prepare-signin-home --repair requires a worker key outside the home"
        );
        let lock = owner.join("loop").join(LOCK_FILE);
        assert!(!lock.exists(), "the refusal creates no lock file");
        repair(prepared(&outside)).expect("preview with a key outside the home");
        assert!(lock.exists(), "the preview takes the lock");
        assert_eq!(std::fs::read(&inside).expect("retained key"), b"key");
    }

    /// ´test:unit:windows-codex-upkeep-writes-nothing-after-a-changed-input´
    #[test]
    fn windows_codex_upkeep_writes_nothing_after_a_changed_input() {
        let root = tempfile::tempdir().expect("fixture");
        let owner = root.path();
        let path = folder(owner, "codex", &private());
        let ssh = file(&path, "ssh_config", &private(), b"planned");
        let mut settings = fixture(owner);
        let record = owner.join("loops.d").join("alpha.env");
        settings.record = Some(RegistryRecord {
            path: record.clone(),
            bytes: "record".into(),
            project: String::new(),
        });
        let home = Home::open(owner, &path).expect("held home");
        let before = home.text("ssh_config").expect("planned input");
        let changes = [home.change("ssh_config", before, "after".into(), Value::Null)];

        std::fs::write(&ssh, "changed").expect("changed input");
        let refusal = apply(&settings, &changes).expect_err("changed input");
        assert!(refusal.contains("changed while planning"), "{refusal}");
        assert!(!record.exists(), "the refusal writes no loop record");
        assert_eq!(std::fs::read(&ssh).expect("retained input"), b"changed");
        assert_eq!(std::fs::read_dir(&path).expect("home").count(), 1);

        std::fs::write(&ssh, "planned").expect("planned input");
        apply(&settings, &changes).expect("unchanged input");
        assert_eq!(std::fs::read(&record).expect("loop record"), b"record");
        assert_eq!(std::fs::read(&ssh).expect("published file"), b"after");
    }

    /// ´test:unit:windows-codex-upkeep-waits-for-the-end-of-a-hold´
    #[test]
    fn windows_codex_upkeep_waits_for_the_end_of_a_hold() {
        let root = tempfile::tempdir().expect("fixture");
        let owner = root.path();
        let path = folder(owner, "codex", &private());
        let ssh = file(&path, "ssh_config", &private(), b"planned");
        let settings = fixture(owner);
        let home = Home::open(owner, &path).expect("held home");
        let before = home.text("ssh_config").expect("planned input");
        let changes = [home.change("ssh_config", before, "after".into(), Value::Null)];

        holds::hold(&ssh, holds::Until::GivenUp(1));
        let refusal =
            within_hold_limit(Duration::ZERO, || apply(&settings, &changes)).expect_err("no wait");
        assert!(
            refusal.starts_with("sign-in-home-publication: ")
                && refusal.contains("0 of 1 files were published"),
            "{refusal}"
        );
        assert_eq!(std::fs::read(&ssh).expect("kept file"), b"planned");
        assert_eq!(std::fs::read_dir(&path).expect("home").count(), 1);

        let changing = change_during_a_hold(&ssh, b"changed");
        let refusal = apply(&settings, &changes).expect_err("changed during the hold");
        assert!(refusal.contains("changed while planning"), "{refusal}");
        drop(changing.join().expect("change"));
        assert_eq!(std::fs::read(&ssh).expect("kept change"), b"changed");
        assert_eq!(std::fs::read_dir(&path).expect("home").count(), 1);
        std::fs::write(&ssh, "planned").expect("planned input");

        holds::hold(&ssh, holds::Until::Refused(1));
        apply(&settings, &changes).expect("upkeep after the hold");
        assert!(!holds::holding());
        assert_eq!(std::fs::read(&ssh).expect("published file"), b"after");
    }
}
