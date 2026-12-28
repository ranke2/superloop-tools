//! Windows siblings of the sign-in home operations.
//!
//! A home holds no link: the charter is a compared copy, the worker key is named by
//! its registered path, and the vendor sign-in stays out, because this host has no
//! projection of it without the refresh secret.

use super::claude_fs::{
    Directory, copy_matches, current_owner, hold, private_directory, read, read_charter,
    read_charter_apart, replace, verify_private,
};
use super::{RegistryRecord, Result, Settings};
use crate::host_refusal::{detail, refused};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use superloop_cli_common::platform::access::{AccessError, AccessPolicy, create_dir_with};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, link_count};
use superloop_cli_common::platform::publish::{Existing, PublishError, publish, stage};

/// The content files of a home. A vendor program may rewrite `config.toml`.
const FILES: [&str; 3] = ["config.toml", "ssh_config", "known_hosts.routes"];

/// The profile directory; `HOME` is not read.
pub(super) fn owner_home() -> Result<PathBuf> {
    crate::caller_home().map_err(|error| error.line())
}

/// The path as the host spells it, for a record that another program reads.
pub(super) fn native_text(path: &Path) -> Result<String> {
    std::path::absolute(path)
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
        .ok_or_else(|| format!("name-not-representable: {}", path.display()))
}

/// The canonical sign-in directory, at the same place below the owner's home as on Unix.
fn sign_in_dir(settings: &Settings) -> PathBuf {
    settings
        .owner
        .join(".config/loops")
        .join(&settings.name)
        .join("lanes/codex")
}

pub(super) fn canonical_auth(settings: &Settings) -> PathBuf {
    sign_in_dir(settings).join("auth.json")
}

/// Check the canonical sign-in by its access rules; its content is not read. Mode 0700
/// and 0600 become a complete rule that lists the owner alone.
pub(super) fn canonical_ready(settings: &Settings) -> Result<bool> {
    if let Err(error) = fs::symlink_metadata(canonical_auth(settings)) {
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(format!("sign-in-source: {error}"))
        };
    }
    (|| {
        let folder = hold(&settings.owner, &sign_in_dir(settings), false)?;
        verify_private(folder.as_handle())?;
        let auth = folder
            .open_file(Path::new("auth.json"), Access::Traverse)
            .map_err(|error| detail(&error))?;
        verify_private(auth.as_handle())?;
        match link_count(auth.as_handle()) {
            Ok(1) => Ok(true),
            Ok(_) => Err("file has more than one name".to_owned()),
            Err(error) => Err(detail(&error)),
        }
    })()
    .map_err(|error| format!("sign-in-source: {error}"))
}

/// Leave the canonical sign-in unbound, because a link needs a privilege here and a copy
/// would be a second complete sign-in. The caller reports the missing part; a present
/// `auth.json` refuses. Nothing is written.
pub(super) fn bind_auth(_settings: &Settings, home: &Path) -> Result<bool> {
    let auth = home.join("auth.json");
    if fs::symlink_metadata(&auth).is_ok() {
        return Err(format!(
            "sign-in-link-conflict: {}; retain it until the owner confirms the canonical login and removes the old entry",
            auth.display()
        ));
    }
    Ok(false)
}

/// Report a prepared home that lacks its sign-in. With `source` the canonical sign-in
/// exists, and the report names it as unbound.
pub(super) fn incomplete(settings: &Settings, source: bool) -> String {
    format!(
        "CODEX-HOME {} INCOMPLETE missing=sign-in{}{}",
        settings.name,
        if settings.nodes.is_empty() {
            " routes=no-active-routes"
        } else {
            ""
        },
        if source {
            format!(" sign-in-unbound={}", canonical_auth(settings).display())
        } else {
            String::new()
        }
    )
}

/// Resolve a key to the path that the host reports for it. A key that only a link
/// reaches resolves to nothing, as an absent one does.
pub(super) fn canonical_key(value: &str, owner: &Path) -> PathBuf {
    let path = value
        .strip_prefix("~/")
        .map_or_else(|| PathBuf::from(value), |rest| owner.join(rest));
    let resolve = |path: PathBuf| {
        let path = std::path::absolute(path).ok()?;
        let name = path.file_name()?;
        let folder = Dir::open_root_with(path.parent()?, Access::Traverse).ok()?;
        folder.open_file(Path::new(name), Access::Traverse).ok()?;
        Some(folder.current_path().ok()?.join(name))
    };
    resolve(path).unwrap_or_default()
}

/// The key that the home's SSH configuration names: the registered key itself.
#[allow(clippy::unnecessary_wraps)] // the Unix sibling derives a name in the home
pub(super) fn home_key(settings: &Settings) -> Result<PathBuf> {
    Ok(settings.key.clone())
}

/// The whole value of one option of an alias, because a quoted path keeps its spaces.
pub(super) fn ssh_value(source: &str, alias: &str, key: &str) -> String {
    let mut active = false;
    for line in source.lines().map(str::trim) {
        let (word, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if word.eq_ignore_ascii_case("host") {
            active = value.split_whitespace().any(|name| name == alias);
        } else if active && word.eq_ignore_ascii_case(key) {
            return value.trim_start().to_owned();
        }
    }
    String::new()
}

/// Require a readable regular charter that no link reaches.
pub fn validate_charter(path: &Path) -> Result<()> {
    read_charter(path).map(drop).map_err(|_| {
        format!(
            "worker charter not found at {}; pass --charter or install the instance publication",
            path.display()
        )
    })
}

/// Require the current charter copy in a private Claude home before a launch.
///
/// # Errors
///
/// Refuses an absent or empty publication, a home that others can access, and a copy
/// that is absent, differs from the publication or is no plain file.
pub fn prepare_claude_charter(home: &Path) -> Result<()> {
    let owner = owner_home()?;
    check_claude_charter(&owner, home, &super::charter(&owner, None)?)
}

/// Refuse the overview of all Claude homes. Its activity evidence comes from the
/// environments of the owner's processes, which this host does not read.
pub(super) fn claude_overview() -> Result<(u8, String)> {
    Err(refused(
        "check-signin-home --backend claude --all",
        "the environments of the owner's processes",
    )
    .line())
}

fn check_claude_charter(owner: &Path, home: &Path, charter: &Path) -> Result<()> {
    super::validate_claude_charter(charter).map_err(|_| format!(
        "claude-charter-source: instance publication unavailable at {}; install the instance publication",
        charter.display()
    ))?;
    // A preparation replaces the copy in one step, so the check takes no lock file.
    let directory = hold(owner, home, false)?;
    verify_private(directory.as_handle())?;
    let copy = home.join("CLAUDE.md");
    let remedy = "run prepare-signin-home --backend claude LOOP --dry-run, then apply its digest";
    match copy_matches(&directory, "CLAUDE.md", charter)? {
        Some(true) => Ok(()),
        Some(false) => Err(format!(
            "claude-charter-outdated: {} differs from the instance publication; {remedy}",
            copy.display()
        )),
        None => Err(format!(
            "claude-charter-copy: {} is absent; {remedy}",
            copy.display()
        )),
    }
}

impl RegistryRecord {
    pub(super) fn plan(&self) -> serde_json::Value {
        serde_json::json!({"path":self.path,"access":"owner-only","before":null,"after":self.bytes,"action":"write"})
    }

    /// Publish the record once, for the owner alone. An existing one stays, and only the
    /// same content counts as written: a simultaneous preparation may have been first.
    pub(super) fn write(&self, owner: &Path) -> Result<()> {
        let refusal =
            |reason: String| format!("registry-record: {}: {reason}", self.path.display());
        let (Some(parent), Some(name)) = (self.path.parent(), self.path.file_name()) else {
            return Err(refusal("path names no file".into()));
        };
        let directory = hold(owner, parent, true).map_err(refusal)?;
        let rule = AccessPolicy::owner_only(current_owner()?);
        let mut staged = name.to_owned();
        staged.push(format!(".new.{}", std::process::id()));
        stage(&directory, &staged, self.bytes.as_bytes(), &rule)
            .map_err(|error| refusal(detail(&error)))?;
        let Err(error) = publish(&directory, &staged, name, Existing::Refuse, false) else {
            return Ok(());
        };
        drop(directory.remove(&staged, Kind::File));
        let present = name.to_str().map(|name| read(&directory, name));
        if matches!(error, PublishError::Exists)
            && matches!(present, Some(Ok(Some(bytes))) if bytes == self.bytes.as_bytes())
        {
            return Ok(());
        }
        Err(refusal(format!("{}; repeat preparation", detail(&error))))
    }
}

/// Check an existing home before a repeated preparation. A charter copy that differs is
/// reported and stays.
pub(super) fn check_existing_home(settings: &Settings) -> Result<()> {
    let home = hold(&settings.owner, &settings.home, false)?;
    verify_private(home.as_handle())?;
    if copy_matches(&home, "AGENTS.md", &settings.charter)? == Some(true) {
        return Ok(());
    }
    Err(format!(
        "codex-charter-outdated: {} is no copy of {}; move the home away and prepare again",
        settings.home.join("AGENTS.md").display(),
        settings.charter.display()
    ))
}

/// Read a content file for the comparison with its expected lines. A refused file
/// counts as empty; [`verify_objects`] names the refusal.
pub(super) fn home_text(settings: &Settings, name: &str) -> String {
    hold(&settings.owner, &settings.home, false)
        .and_then(|home| read(&home, name))
        .ok()
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

/// Judge the home's rule, sign-in, charter copy and content files without changing them.
pub(super) fn verify_objects(settings: &mut Settings) -> Result<()> {
    // Without an own identity no rule can be judged, which is a failure and no finding.
    current_owner()?;
    let home = match hold(&settings.owner, &settings.home, false) {
        Ok(home) => home,
        Err(error) => {
            settings.missing.push(format!("home-access: {error}"));
            return Ok(());
        }
    };
    if let Err(error) = verify_private(home.as_handle()) {
        settings.missing.push(format!("home-access: {error}"));
    }
    settings.missing.push(
        match crate::held::exists_no_follow(&home, "auth.json") {
            Ok(false) => "sign-in",
            // No program of this host writes a projection, so any entry is a credential.
            Ok(true) | Err(_) => "sign-in-link",
        }
        .into(),
    );
    if canonical_ready(settings).is_err() {
        settings.missing.push("sign-in-source".into());
    }
    match copy_matches(&home, "AGENTS.md", &settings.charter) {
        Ok(Some(true)) => {}
        Ok(Some(false)) => settings.missing.push("charter-outdated".into()),
        Ok(None) => settings.missing.push("AGENTS.md".into()),
        Err(error) => settings.missing.push(format!("AGENTS.md-access: {error}")),
    }
    for name in FILES {
        if let Err(error) = read(&home, name) {
            settings.missing.push(format!("{name}-access: {error}"));
        }
    }
    Ok(())
}

/// Refuse a path that an OpenSSH configuration cannot name.
pub(super) fn check_ssh_path(path: &Path) -> Result<()> {
    if path.to_str().is_some_and(|text| !text.contains("${")) {
        return Ok(());
    }
    Err(format!(
        "name-not-representable: {} in an OpenSSH configuration",
        path.display()
    ))
}

/// Refuse a path that the line rules of the upkeep would read differently from OpenSSH.
pub(super) fn check_plain_path(path: &Path) -> Result<()> {
    check_ssh_path(path)?;
    if path
        .to_string_lossy()
        .contains(|c: char| c == '#' || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "name-not-representable: {} in a rewritten OpenSSH configuration",
            path.display()
        ));
    }
    Ok(())
}

/// Read the charter for its copy in a home. A charter operand that reaches a sign-in of
/// the loop or the worker key refuses, because the copy would hold a credential.
pub(super) fn copied_charter(settings: &Settings) -> Result<Vec<u8>> {
    let claude = std::path::absolute(settings.claude_home.join(".credentials.json"))
        .map_err(|error| format!("--claude-home: {error}"))?;
    let mut secrets = vec![
        canonical_auth(settings),
        settings.home.join("auth.json"),
        claude,
    ];
    if !settings.key.as_os_str().is_empty() {
        secrets.push(settings.key.clone());
    }
    read_charter_apart(&settings.charter, &secrets)
}

/// A home under its preliminary name. Dropping it removes what was not published.
struct StagedHome<'a> {
    parent: &'a Dir,
    name: OsString,
}

impl Drop for StagedHome<'_> {
    fn drop(&mut self) {
        // After the publication nothing has this name. A leftover of a failed removal
        // keeps it, and no reader looks for it.
        if let Ok(staged) = self.parent.open_dir(Path::new(&self.name), Access::Write) {
            for entry in staged.read_dir().unwrap_or_default() {
                drop(staged.remove(&entry.name, Kind::File));
            }
        }
        drop(self.parent.remove(&self.name, Kind::Directory));
    }
}

/// Create the directory of a new home beside its final place. The held directory comes
/// last, because locals drop in reverse order and a held directory cannot be removed.
fn stage_home<'a>(parent: &'a Dir, target: &OsStr) -> Result<(StagedHome<'a>, Dir)> {
    static NEXT_STAGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let rule = private_directory()?;
    loop {
        let sequence = NEXT_STAGE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut name = target.to_owned();
        name.push(format!(".new.{}.{sequence}", std::process::id()));
        match create_dir_with(parent, &name, &rule) {
            Ok(directory) => return Ok((StagedHome { parent, name }, directory)),
            Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(error) => return Err(format!("sign-in-stage: {}", detail(&error))),
        }
    }
}

/// Build the home under a preliminary name and publish it once under its final one. An
/// object that has the final name by then stays.
pub(super) fn create(settings: &Settings) -> Result<String> {
    check_ssh_path(&settings.home)?;
    check_ssh_path(&settings.key)?;
    let charter = copied_charter(settings)?;
    // An unsafe source refuses before anything is created.
    let source = canonical_ready(settings)?;
    let mut ssh = super::header(settings);
    for node in &settings.nodes {
        ssh.push_str(&super::worker_stanza(settings, node)?);
    }
    let known = crate::routes::known_hosts(&settings.routes);
    let [config_name, ssh_name, known_name] = FILES;

    let parent = settings.home.parent().ok_or("home parent missing")?;
    let parent = Directory::open(&settings.owner, parent, true)?;
    let config = super::config(settings);
    publish_home(
        &parent.held,
        &settings.home,
        [
            (config_name, config.as_bytes()),
            (ssh_name, ssh.as_bytes()),
            (known_name, known.as_bytes()),
            ("AGENTS.md", charter.as_slice()),
        ],
    )?;
    Ok(incomplete(settings, source))
}

/// Build a home from its files under a preliminary name in the held parent and publish
/// it once. Every file and the folder are requested to be written through.
pub(super) fn publish_home<'a>(
    parent: &Dir,
    home: &Path,
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<()> {
    let target = home.file_name().ok_or("home name missing")?;
    let (staged, directory) = stage_home(parent, target)?;
    for (name, bytes) in files {
        // The publication of a folder does not write the files below it through.
        replace(&directory, name, bytes)?;
    }
    // The host renames no directory that a handle holds.
    drop(directory);
    #[cfg(debug_assertions)]
    if std::env::var_os("SUPERLOOP_SIGNIN_TEST_CREATE_FAILURE").is_some() {
        return Err("injected creation failure before publication".into());
    }
    publish(parent, &staged.name, target, Existing::Refuse, true)
        .map(drop)
        .map_err(|error| match error {
            PublishError::Exists => format!(
                "sign-in-home-exists: {} appeared during preparation and stays",
                home.display()
            ),
            error => format!("sign-in-home-publication: {}", detail(&error)),
        })
}

#[cfg(test)]
mod tests {
    use super::{
        RegistryRecord, canonical_key, check_claude_charter, check_plain_path, check_ssh_path,
        native_text, ssh_value,
    };
    use crate::pinned::fixtures::{file, folder, junction, private, shared};
    use std::path::{Path, PathBuf};

    /// ´test:unit:windows-claude-charter-accepts-only-a-current-copy-in-a-private-home´
    #[test]
    fn windows_claude_charter_accepts_only_a_current_copy_in_a_private_home() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let charter = file(owner, "charter.md", &private(), b"charter");
        let home = folder(owner, "claude", &private());
        let refusal = |home: &Path| {
            check_claude_charter(owner, home, &charter).expect_err("refused charter copy")
        };
        assert!(refusal(&home).starts_with("claude-charter-copy: "));
        let copy = file(&home, "CLAUDE.md", &private(), b"charter");
        check_claude_charter(owner, &home, &charter).expect("current copy");
        let entries = |home: &Path| std::fs::read_dir(home).expect("home").count();
        assert_eq!(entries(&home), 1, "the check adds nothing");

        std::fs::write(&charter, "new charter").expect("new publication");
        assert!(refusal(&home).starts_with("claude-charter-outdated: "));
        assert_eq!(std::fs::read(&copy).expect("retained copy"), b"charter");
        std::fs::write(&charter, "").expect("empty publication");
        assert!(refusal(&home).starts_with("claude-charter-source: "));
        std::fs::write(&charter, "charter").expect("publication");

        std::fs::remove_file(&copy).expect("removed copy");
        junction(&copy, owner);
        assert!(refusal(&home).starts_with("sign-in-home-file: CLAUDE.md: "));

        let open = folder(owner, "shared", &shared());
        file(&open, "CLAUDE.md", &private(), b"charter");
        assert!(refusal(&open).contains("access-policy-mismatch"));
        assert_eq!(entries(&open), 1, "the refusal adds nothing");
    }

    /// ´test:unit:windows-registry-record-stays-when-its-content-differs´
    #[test]
    fn windows_registry_record_stays_when_its_content_differs() {
        let fixture = tempfile::tempdir().expect("fixture");
        let folder = fixture.path().join("loops.d");
        let record = |bytes: &str| RegistryRecord {
            path: folder.join("alpha.env"),
            bytes: bytes.to_owned(),
            project: String::new(),
        };
        record("first").write(fixture.path()).expect("new record");
        record("first").write(fixture.path()).expect("same record");
        let refusal = record("second")
            .write(fixture.path())
            .expect_err("other record");
        assert!(refusal.starts_with("registry-record: "), "{refusal}");
        assert_eq!(
            std::fs::read(folder.join("alpha.env")).expect("retained record"),
            b"first"
        );
        assert_eq!(std::fs::read_dir(&folder).expect("folder").count(), 1);
    }

    /// ´test:unit:windows-worker-key-resolves-without-a-link-or-a-verbatim-prefix´
    #[test]
    fn windows_worker_key_resolves_without_a_link_or_a_verbatim_prefix() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let keys = folder(owner, "keys", &private());
        let key = file(&keys, "worker", &private(), b"key");
        let resolved = canonical_key("~/keys/worker", owner);
        assert!(resolved.ends_with(Path::new("keys").join("worker")));
        assert!(!resolved.display().to_string().starts_with(r"\\?\"));
        let spelled = key.display().to_string().replace('\\', "/");
        assert_eq!(canonical_key(&spelled, owner), resolved);

        junction(&owner.join("link"), &keys);
        for value in ["", "~/absent", "~/keys", "~/link/worker"] {
            assert_eq!(canonical_key(value, owner), PathBuf::new(), "{value}");
        }
    }

    /// ´test:unit:windows-ssh-value-keeps-a-quoted-path-whole´
    #[test]
    fn windows_ssh_value_keeps_a_quoted_path_whole() {
        let source = "Host other\n  IdentityFile C:/other\nHost a b\n  identityfile \"C:/two words/key\"\n  Port 22\n";
        assert_eq!(
            ssh_value(source, "b", "IdentityFile"),
            "\"C:/two words/key\""
        );
        assert_eq!(ssh_value(source, "b", "port"), "22");
        assert_eq!(ssh_value(source, "b", "user"), "");
        assert_eq!(ssh_value(source, "absent", "port"), "");
    }

    /// ´test:unit:windows-signin-paths-refuse-what-a-reader-would-change´
    #[test]
    fn windows_signin_paths_refuse_what_a_reader_would_change() {
        use std::os::windows::ffi::OsStringExt as _;
        assert_eq!(
            native_text(Path::new(r"C:\owner/work/alpha")).as_deref(),
            Ok(r"C:\owner\work\alpha")
        );
        let quotable = Path::new(r"C:\two words\100%");
        check_ssh_path(quotable).expect("quotable path");
        check_plain_path(quotable).expect("quotable path in a rewritten file");
        let unpaired = PathBuf::from(std::ffi::OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800]));
        for refusal in [
            native_text(&unpaired).map(drop),
            check_ssh_path(&unpaired),
            check_ssh_path(Path::new(r"C:\${USER}\key")),
            check_plain_path(Path::new(r"C:\${USER}\key")),
            check_plain_path(Path::new(r"C:\a#b\key")),
            check_plain_path(Path::new("C:\\a\u{a0}b\\key")),
        ] {
            let refusal = refusal.expect_err("path without a faithful text");
            assert!(refusal.starts_with("name-not-representable: "), "{refusal}");
        }
    }
}
