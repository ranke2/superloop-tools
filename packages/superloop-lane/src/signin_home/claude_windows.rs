//! The Windows sibling of the Claude home preparation.
//!
//! The home holds no link: the charter is a copy that a preparation replaces under its
//! digest like every other managed file. The node wrapper is a script of a Linux host, so
//! the home has none and the report says so. The sign-in is never opened.

use super::{
    Options, change_digests, digest, existing_parent, file_previews, narrowed_settings,
    observed_plan_digest, options, rule_changes, selected, settings_findings, ssh,
};
use crate::held::{DRIVEN_HOLD_LIMIT, within_hold_limit};
use crate::host_refusal::{detail, refused};
use crate::routes::{self, Row};
use crate::signin_home::Result;
use crate::signin_home::claude_fs::{Directory, hold, read, read_charter, replace, verify_private};
use crate::signin_home::windows::{check_ssh_path, publish_home};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use superloop_cli_common::platform::dir::{Dir, EntryKind, identity};

const CHARTER: &str = "CLAUDE.md";
const KNOWN_HOSTS: &str = "known_hosts.routes";
const SETTINGS: &str = "settings.json";
const SSH: &str = "ssh_config";

/// Refuse the move of a previous home, which lies in another directory.
pub(super) fn move_refusal() -> String {
    refused(
        "prepare-signin-home --backend claude --move-from",
        "a rename between held directories that never replaces",
    )
    .line()
}

/// Refuse a pool form, which moves complete sign-ins between the home and the loop.
pub(super) fn pool_refusal(form: &str) -> String {
    refused(
        &format!("prepare-signin-home --backend claude {form}"),
        "a sign-in pool in the private area of the loop",
    )
    .line()
}

/// Read the launch settings of a home whose rule lists the owner alone. A preparation
/// replaces the file in one step, so the check takes no lock file.
pub(super) fn launch_settings(owner: &Path, home: &Path) -> Result<Option<Vec<u8>>> {
    let directory = hold(owner, home, false)?;
    verify_private(directory.as_handle())?;
    read(&directory, SETTINGS)
}

/// Hold an existing home that lists the owner alone. An absent one is `None`.
fn existing_home(options: &Options) -> Result<Option<Dir>> {
    match fs::symlink_metadata(&options.home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        found => found.map_err(|error| error.to_string())?,
    };
    let home = hold(&options.owner, &options.home, false)?;
    verify_private(home.as_handle())?;
    Ok(Some(home))
}

/// The settings that a home without a node wrapper requires.
fn required_settings(options: &Options) -> Result<String> {
    // Without rows the rendered settings release no wrapper command.
    routes::render(&[], &options.owner, &options.name)
        .remove("claude.owner-settings.json")
        .ok_or_else(|| "claude-home-settings: rendered settings".into())
}

fn worker_stanzas(rows: &[Row], home: &Path) -> String {
    let known = home.join(KNOWN_HOSTS);
    rows.iter()
        .map(|row| {
            let key = Path::new(&row["worker_identity"]);
            routes::stanza(row, "worker_alias", key, &known, "yes")
        })
        .collect()
}

/// Report the state before the preparation. The sign-in is named by its kind alone.
fn report(
    home: Option<&Dir>,
    before: &BTreeMap<&str, Option<Vec<u8>>>,
    files: &BTreeMap<&str, Vec<u8>>,
    required: &str,
    rows: &[Row],
) -> Result<Value> {
    let entries = home
        .map(Dir::read_dir)
        .transpose()
        .map_err(|error| format!("claude-home-metadata: {}", detail(&error)))?
        .unwrap_or_default();
    let kind = |name: &str| {
        entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .map(|entry| match entry.kind {
                EntryKind::Directory => "directory",
                EntryKind::File => "file",
                EntryKind::Link => "link",
            })
    };
    let mut findings = settings_findings(before[SETTINGS].as_deref(), required, &[])?;
    findings.push(json!({"name":"sandbox-effect-unmeasured","field":"/sandbox/enabled"}));
    if !rows.is_empty() {
        let nodes = rows.iter().map(|row| &row["node"]).collect::<Vec<_>>();
        findings.push(json!({"name":"node-wrapper-unsupported","nodes":nodes}));
    }
    let charter = before[CHARTER].as_ref();
    if charter.is_some_and(|copy| *copy != files[CHARTER]) {
        findings.push(json!({"name":"charter-outdated","path":CHARTER}));
    }
    let sign_in = kind(".credentials.json");
    Ok(
        json!({"sign_in":if sign_in.is_some() {"present"} else {"absent"},"credential_metadata":sign_in.map(|kind| json!({"kind":kind})),"charter_present":charter.is_some(),"keys":kind("keys").map(|kind| json!({"kind":kind})),"findings":findings,"created_settings_fragment_only":true}),
    )
}

fn apply(
    options: &Options,
    parent: Option<&Directory>,
    home: Option<&Dir>,
    files: &BTreeMap<&str, Vec<u8>>,
    before: &BTreeMap<&str, Option<Vec<u8>>>,
) -> Result<()> {
    if let Some(home) = home {
        for (name, bytes) in before {
            if read(home, name)? != *bytes {
                return Err(format!("claude-home-input-changed: {name}"));
            }
        }
        // Another preparation waits for the lock, so all files share one limit. A wait for
        // one file gives time to change the next, so each is compared once more.
        return within_hold_limit(DRIVEN_HOLD_LIMIT, || {
            for (name, bytes) in files {
                if before[name].as_ref() != Some(bytes) {
                    if read(home, name)? != before[name] {
                        return Err(format!("claude-home-input-changed: {name}"));
                    }
                    replace(home, name, bytes)?;
                }
            }
            Ok(())
        });
    }
    let created;
    let parent = if let Some(parent) = parent {
        parent
    } else {
        let path = options
            .home
            .parent()
            .ok_or("claude-home-path: missing parent")?;
        created = Directory::open(&options.owner, path, true)?;
        &created
    };
    let files = files.iter().map(|(name, bytes)| (*name, bytes.as_slice()));
    publish_home(&parent.held, &options.home, files)
}

/// Preview the Claude home or apply the preview that a digest names. The lock file of the
/// loop's folder admits one preparation at a time; a preview creates it in an existing
/// folder and changes nothing else.
pub(in crate::signin_home) fn run(args: &[String], check: bool) -> Result<String> {
    let options = options(args, check)?;
    check_ssh_path(&options.home)?;
    let previous = options.owner.join(format!(".claude-{}", options.name));
    if fs::symlink_metadata(&previous).is_ok() {
        return Err(format!(
            "claude-home-previous-layout: {}: move the previous home away first",
            previous.display()
        ));
    }
    let parent = existing_parent(&options)?;
    let home = existing_home(&options)?;
    if options.reconcile && home.is_none() {
        return Err("claude-home-absent".into());
    }
    let (mut rows, retired) = selected(&options)?;
    let known_hosts = routes::known_hosts(&rows);
    if let Some(nodes) = &options.nodes {
        rows.retain(|row| nodes.contains(&row["node"]));
    }
    let required = required_settings(&options)?;
    let mut before = BTreeMap::new();
    for name in [CHARTER, KNOWN_HOSTS, SETTINGS, SSH] {
        let bytes = home.as_ref().map(|home| read(home, name)).transpose()?;
        before.insert(name, bytes.flatten());
    }
    let stanzas = worker_stanzas(&rows, &options.home);
    let ssh = ssh(before[SSH].as_deref(), &stanzas, &rows, &retired)?;
    let mut files = BTreeMap::from([
        (CHARTER, read_charter(&options.charter)?),
        (KNOWN_HOSTS, known_hosts.into_bytes()),
        (SSH, ssh.into_bytes()),
    ]);
    if let Some(after) = narrowed_settings(before[SETTINGS].as_deref(), &required)? {
        files.insert(SETTINGS, after);
    }
    let held = home
        .as_ref()
        .map(|home| identity(home.as_handle()).map(|identity| identity.to_string()))
        .transpose()
        .map_err(|error| format!("claude-home-identity: {}", detail(&error)))?;
    let changes = change_digests(&files, &before);
    let mut plan = json!({"charter":options.charter,"loop":options.name,"home":options.home,"identity":held,"create":home.is_none(),"files":changes,"settings_digest":before[SETTINGS].as_ref().map(|bytes| digest(bytes))});
    plan["rules"] = rule_changes(
        before[SETTINGS].as_deref(),
        files.get(SETTINGS).map(Vec::as_slice),
    )?;
    let preview_digest = observed_plan_digest(&mut plan, &rows);
    plan["file_digests"] = json!(changes);
    plan["files"] = json!(file_previews(&options.home, &files, &before)?);
    let report = report(home.as_ref(), &before, &files, &required, &rows)?;
    if let Some(expected) = &options.digest {
        if !expected.eq_ignore_ascii_case(&preview_digest) {
            return Err("claude-home-digest: repeat --dry-run".into());
        }
        apply(&options, parent.as_ref(), home.as_ref(), &files, &before)?;
    }
    Ok(json!({"charter":options.charter,"plan":plan,"digest":preview_digest,"changed":changes.len() + usize::from(home.is_none()),"report":report,"outcome":if options.dry_run {"preview"} else {"applied"}}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held::holds;
    use crate::pinned::fixtures::{file, folder, private};
    use std::time::{Duration, Instant};

    /// The first file is held while another program changes the next one.
    ///
    /// ´test:unit:windows-claude-home-keeps-a-later-file-that-changes-during-the-wait´
    #[test]
    fn windows_claude_home_keeps_a_later_file_that_changes_during_the_wait() {
        let fixture = tempfile::tempdir().expect("fixture");
        let path = folder(fixture.path(), "home", &private());
        let charter = file(&path, CHARTER, &private(), b"old charter");
        let ssh = file(&path, SSH, &private(), b"old ssh");
        let options = Options {
            owner: fixture.path().to_path_buf(),
            name: "alpha".into(),
            home: path.clone(),
            charter: fixture.path().join("charter"),
            dry_run: false,
            digest: None,
            reconcile: false,
            nodes: None,
        };
        let before = BTreeMap::from([
            (CHARTER, Some(b"old charter".to_vec())),
            (SSH, Some(b"old ssh".to_vec())),
        ]);
        let files = BTreeMap::from([
            (CHARTER, b"new charter".to_vec()),
            (SSH, b"new ssh".to_vec()),
        ]);
        let holder = holds::open(&charter);
        let (names, changed) = (path.clone(), ssh.clone());
        let change = std::thread::spawn(move || {
            let count = || fs::read_dir(&names).expect("home").count();
            let end = Instant::now() + Duration::from_secs(60);
            while count() == 2 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            fs::write(&changed, b"changed").expect("change during the wait");
            drop(holder);
        });
        let home = hold(fixture.path(), &path, false).expect("held home");
        assert_eq!(
            apply(&options, None, Some(&home), &files, &before),
            Err("claude-home-input-changed: ssh_config".into())
        );
        change.join().expect("change");
        assert_eq!(fs::read(&charter).expect("charter"), b"new charter");
        assert_eq!(fs::read(&ssh).expect("kept change"), b"changed");
        assert_eq!(fs::read_dir(&path).expect("home").count(), 2);
    }
}
