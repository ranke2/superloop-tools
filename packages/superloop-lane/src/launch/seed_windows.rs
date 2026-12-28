//! Windows sibling of the seeding of declared local repositories.
//!
//! The owner's entry on a new home's repositories passes to what Git creates in them, and
//! so does the worker's, so no object changes hands after the seeding. Git writes only
//! into the new repository and borrows the objects of the source for single calls. The
//! source is therefore neither its working place nor a source of settings, and no
//! transport starts.

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessError, verify_only_trusted_can_replace};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind, identity};

use super::DeclaredSource;
use super::checkout::bare_git;
use crate::account::Account;
use crate::error::LaneError;
use crate::held::{current_owner, verify_private};
use crate::host_refusal::detail;
use crate::pinned::{hold_trusted, path_word, trusted};
use crate::plan::Plan;

const MAX_DEPTH: usize = 16;

fn refused(kind: &'static str, name: &str, reason: impl std::fmt::Display) -> LaneError {
    LaneError::input(kind, format!("{name}: {reason}"))
}

/// Hold a loop's repository, which only the owner, the host and its administrators can
/// replace, and name its identity. The folder above it carries the owner's rule alone.
fn source_bare(owner_home: &Path, loop_name: &str, name: &str) -> Result<(Dir, String), LaneError> {
    let folder = [".var", "loops", loop_name, "src"]
        .iter()
        .fold(owner_home.to_path_buf(), |path, part| path.join(part));
    let leaf = format!("{name}.git");
    let path = folder.join(&leaf);
    let trusted = trusted(Account::Owner)?;
    let refuse = |place: &Path, error: &AccessError| {
        let kind = if matches!(error, AccessError::UntrustedReplacer { .. }) {
            "source-seed-owner"
        } else {
            "source-seed-path"
        };
        refused(
            kind,
            name,
            format!("{}: {}", place.display(), detail(error)),
        )
    };
    let held = hold_trusted(&folder, &trusted, Access::Traverse)
        .map_err(|(reached, error)| refuse(&reached, &error))?;
    current_owner()
        .and_then(|owner| verify_private(held.as_handle(), &owner))
        .map_err(|error| {
            refused(
                "source-seed-owner",
                name,
                format!("{}: {error}", folder.display()),
            )
        })?;
    let bare = held
        .open_dir(Path::new(&leaf), Access::Read)
        .map_err(AccessError::from)
        .and_then(|bare| verify_only_trusted_can_replace(bare.as_handle(), &trusted).map(|()| bare))
        .map_err(|error| refuse(&path, &error))?;
    for forbidden in [
        "commondir",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ] {
        match bare.open_file(Path::new(forbidden), Access::Traverse) {
            Err(DirError::NotFound) => {}
            _ => {
                return Err(refused(
                    "source-seed-path",
                    name,
                    format!("{forbidden} is forbidden"),
                ));
            }
        }
    }
    let config = bare
        .open_file(Path::new("config"), Access::Read)
        .map_err(AccessError::from)
        .and_then(|config| {
            verify_only_trusted_can_replace(config.as_handle(), &trusted).map(|()| config)
        })
        .map_err(|error| refuse(&path.join("config"), &error))?;
    let mut text = String::new();
    config
        .take(65_537)
        .read_to_string(&mut text)
        .map_err(|error| refused("source-seed-path", name, format!("config: {error}")))?;
    if text.len() > 65_536 {
        return Err(refused("source-seed-path", name, "config exceeds bound"));
    }
    let foreign = |line: &str| {
        line.trim()
            .to_ascii_lowercase()
            .strip_prefix('[')
            .map(str::trim_start)
            .is_some_and(|section| {
                ["remote", "include", "url"]
                    .iter()
                    .any(|word| section.starts_with(word))
            })
    };
    if text.lines().any(foreign) {
        return Err(refused(
            "source-seed-path",
            name,
            "source config names a remote or include",
        ));
    }
    let found = identity(bare.as_handle())
        .map_err(|error| refused("source-seed-path", name, detail(&error)))?;
    Ok((bare, found.to_string()))
}

/// The text of a successful answer of Git.
fn answer(kind: &'static str, name: &str, output: &Output) -> Result<String, LaneError> {
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr);
        return Err(refused(
            kind,
            name,
            format!(
                "git exited {}: {}",
                output.status,
                text.trim_end().chars().take(512).collect::<String>()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_owned())
}

/// Give one new empty repository the history of its seed, one ref and the lane branch.
///
/// The packing program writes its unfinished files into its own object directory, so that
/// is the new repository's; `verify-pack` then reads every object again, as a fetch does.
fn seed_one(owner_home: &Path, plan: &Plan, source: &DeclaredSource) -> Result<Value, LaneError> {
    let name = source.name.as_str();
    let Some(seed) = source.seed.as_deref() else {
        return Ok(
            json!({"name":name,"seed":null,"source_identity":null,"seeded_at_unix_ns":null}),
        );
    };
    let word = |key: &str| {
        plan.document[key]
            .as_str()
            .ok_or_else(|| refused("source-seed-head", name, format!("{key} is absent")))
    };
    let (loop_name, run) = (word("loop")?, word("run")?);
    let place = plan
        .home
        .join(".local")
        .join("sources")
        .join(format!("{name}.git"));
    let bare = Dir::open_root(&place)
        .map_err(|error| refused("source-seed-path", name, detail(&error)))?;
    let (held_source, source_identity) = source_bare(owner_home, loop_name, name)?;
    let lent = held_source
        .open_dir(Path::new("objects"), Access::Read)
        .and_then(|objects| objects.current_path())
        .map_err(|error| refused("source-seed-path", name, detail(&error)))?;
    let lent = path_word(&lent, "source-seed-path")?;
    // Git splits the list of lent directories here and unquotes a leading quote.
    if lent.contains(';') {
        return Err(refused(
            "source-seed-path",
            name,
            "source path contains a semicolon",
        ));
    }
    let lent = [("GIT_ALTERNATE_OBJECT_DIRECTORIES", lent.as_str())];
    let git = |kind: &'static str, words: &[&str]| {
        bare_git(&bare, &[], words).and_then(|output| answer(kind, name, &output))
    };
    let lending = |kind: &'static str, words: &[&str]| {
        bare_git(&bare, &lent, words).and_then(|output| answer(kind, name, &output))
    };

    if lending("source-seed-object", &["cat-file", "-t", seed])? != "commit" {
        return Err(refused(
            "source-seed-type",
            name,
            format!("{seed} is not a commit"),
        ));
    }
    let seed_ref = format!("refs/seeds/{name}");
    lending("source-seed-ref", &["update-ref", &seed_ref, seed])?;
    let packs = path_word(&place.join("objects").join("pack"), "source-seed-path")?;
    let pack = lending(
        "source-seed-fetch",
        &["pack-objects", "-q", "--all", &format!(r"{packs}\pack")],
    )?;
    if source_bare(owner_home, loop_name, name)?.1 != source_identity {
        return Err(refused(
            "source-seed-identity",
            name,
            "source path changed during the copy",
        ));
    }
    git(
        "source-seed-fetch",
        &["verify-pack", &format!(r"{packs}\pack-{pack}.idx")],
    )?;
    git(
        "source-seed-fetch",
        &["fsck", "--connectivity-only", "--no-reflogs", seed],
    )?;
    if git("source-seed-ref", &["rev-parse", "--verify", &seed_ref])? != seed {
        return Err(refused(
            "source-seed-ref",
            name,
            "seed ref differs from requested object",
        ));
    }
    if git("source-seed-ref", &["for-each-ref", "--format=%(refname)"])? != seed_ref {
        return Err(refused(
            "source-seed-ref",
            name,
            "destination has another ref",
        ));
    }
    let branch = format!("refs/heads/lane/{run}");
    git("source-seed-head", &["symbolic-ref", "HEAD", &branch])?;
    if git("source-seed-head", &["symbolic-ref", "HEAD"])? != branch {
        return Err(refused(
            "source-seed-head",
            name,
            "HEAD differs from lane branch",
        ));
    }
    let instant = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| refused("source-seed-time", name, error))?
        .as_nanos();
    Ok(
        json!({"name":name,"seed":seed,"source_identity":{"file":source_identity},"seeded_at_unix_ns":instant}),
    )
}

/// Seed each declared repository of a new home and return the rows of its record. The
/// caller holds the folders of the home and removes the repositories after a refusal.
///
/// # Errors
///
/// Refuses a source that others can replace or that borrows objects, an object that is
/// no commit of it, and an incomplete copy.
pub fn seed_sources(
    owner_home: &Path,
    plan: &Plan,
    sources: &[DeclaredSource],
) -> Result<Vec<Value>, LaneError> {
    sources
        .iter()
        .map(|source| seed_one(owner_home, plan, source))
        .collect()
}

/// Remove a tree of folders and files, Git's read-only objects among them. A link is
/// refused and stays.
fn remove_tree(parent: &Dir, name: &OsStr, path: &Path, depth: usize) -> Result<(), LaneError> {
    let refuse = |error: &dyn std::error::Error| {
        refused(
            "source-seed-cleanup",
            &path.display().to_string(),
            detail(error),
        )
    };
    if depth > MAX_DEPTH {
        return Err(refused(
            "source-seed-cleanup",
            &path.display().to_string(),
            "directory depth exceeds bound",
        ));
    }
    let held = parent
        .open_dir(Path::new(name), Access::Read)
        .map_err(|error| refuse(&error))?;
    for entry in held.read_dir().map_err(|error| refuse(&error))? {
        if entry.kind == EntryKind::Directory {
            remove_tree(&held, &entry.name, &path.join(&entry.name), depth + 1)?;
        } else {
            held.remove(&entry.name, Kind::File).map_err(|error| {
                refused(
                    "source-seed-cleanup",
                    &path.join(&entry.name).display().to_string(),
                    detail(&error),
                )
            })?;
        }
    }
    // A held folder cannot be removed.
    drop(held);
    parent
        .remove(name, Kind::Directory)
        .map_err(|error| refuse(&error))
}

/// Remove the repositories that were made for the declared sources.
///
/// # Errors
///
/// Names the first object that is left.
pub fn cleanup_created(root: &Path, sources: &[DeclaredSource]) -> Result<(), LaneError> {
    let parent = Dir::open_root(root)
        .map_err(|error| refused("source-seed-cleanup", "sources", detail(&error)))?;
    for source in sources {
        let name = format!("{}.git", source.name);
        remove_tree(&parent, OsStr::new(&name), &root.join(&name), 0)?;
    }
    Ok(())
}

#[cfg(test)]
pub mod fixtures {
    use std::fs;
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::dir::Dir;

    use crate::launch::checkout::bare_git;
    use crate::pinned::fixtures::{folder, private};

    /// A loop's repository with two commits, of which the first is the seed.
    pub struct Source {
        pub bare: PathBuf,
        pub seed: String,
        pub later: String,
    }

    /// Run the host's git, which the calling test chose, in a bare repository.
    pub fn git(bare: &Path, words: &[&str]) -> String {
        let held = Dir::open_root(bare).expect("held bare");
        let output = bare_git(&held, &[], words).expect("git");
        assert!(output.status.success(), "{words:?}: {output:?}");
        String::from_utf8(output.stdout)
            .expect("git text")
            .trim()
            .to_owned()
    }

    /// Store a commit of the empty tree and return its name.
    pub fn commit(bare: &Path, parent: Option<&str>, message: &str) -> String {
        let tree = git(bare, &["mktree"]);
        let mut words = vec![
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit-tree",
            &tree,
            "-m",
            message,
        ];
        if let Some(parent) = parent {
            words.extend(["-p", parent]);
        }
        git(bare, &words)
    }

    /// Make the repository of a loop below an owner's home. It has a hook.
    pub fn source(owner_home: &Path, loop_name: &str, name: &str) -> Source {
        let mut place = owner_home.to_path_buf();
        for part in [".var", "loops", loop_name, "src"] {
            place = if place.join(part).is_dir() {
                place.join(part)
            } else {
                folder(&place, part, &private().for_subtree())
            };
        }
        let bare = folder(&place, &format!("{name}.git"), &private().for_subtree());
        git(&bare, &["init", "-q", "--bare"]);
        fs::create_dir_all(bare.join("hooks")).expect("hooks");
        fs::write(bare.join("hooks").join("post-checkout"), b"#!/bin/sh\n").expect("hook");
        let seed = commit(&bare, None, "seed");
        let later = commit(&bare, Some(&seed), "later");
        git(&bare, &["update-ref", "refs/heads/main", &later]);
        Source { bare, seed, later }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::fixtures::{git, source};
    use super::{cleanup_created, seed_sources};
    use crate::launch::DeclaredSource;
    use crate::launch::checkout::use_host_git;
    use crate::pinned::fixtures::{folder, junction, open_folder, private, shared};
    use crate::plan::Plan;

    fn declared(name: &str, seed: &str) -> [DeclaredSource; 1] {
        [DeclaredSource {
            name: name.into(),
            seed: Some(seed.into()),
        }]
    }

    /// A plan whose home holds one new repository, without a hook.
    fn prepared(root: &Path) -> (Plan, PathBuf) {
        let home = folder(root, "home", &private().for_subtree());
        let sources = home.join(".local").join("sources");
        let bare = sources.join("tool.git");
        fs::create_dir_all(&bare).expect("new bare");
        git(&bare, &["init", "-q", "--bare", "--template="]);
        let plan = Plan {
            driver_dir: root.join("run"),
            letter: home.join("brief.txt"),
            document: json!({"loop":"alpha","run":"one"}),
            home,
        };
        (plan, sources)
    }

    /// ´test:unit:windows-seed-copies-one-history-without-hooks-or-loans´
    #[test]
    fn windows_seed_copies_one_history_without_hooks_or_loans() {
        use_host_git();
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let source = source(root, "alpha", "tool");
        let (plan, sources) = prepared(root);
        let rows =
            seed_sources(root, &plan, &declared("tool", &source.seed)).expect("seeded source");
        assert_eq!(rows[0]["seed"], source.seed.as_str());
        assert!(super::super::checkpoint::recorded_identity(
            &rows[0]["source_identity"]
        ));

        // The copy stands alone once the source is gone.
        fs::rename(&source.bare, source.bare.with_extension("gone")).expect("moved source");
        let bare = sources.join("tool.git");
        assert_eq!(git(&bare, &["cat-file", "-t", &source.seed]), "commit");
        assert_eq!(
            git(&bare, &["for-each-ref", "--format=%(refname)"]),
            "refs/seeds/tool"
        );
        assert_eq!(git(&bare, &["symbolic-ref", "HEAD"]), "refs/heads/lane/one");
        assert_eq!(
            git(&bare, &["rev-list", "--all", "--count"]),
            "1",
            "the later commit {} stays out",
            source.later
        );
        assert!(!bare.join("hooks").join("post-checkout").exists());
        assert!(!bare.join(r"objects\info\alternates").exists());
    }

    /// ´test:unit:windows-seed-refuses-unsafe-sources-and-other-objects´
    #[test]
    fn windows_seed_refuses_unsafe_sources_and_other_objects() {
        use_host_git();
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let source = source(root, "alpha", "tool");
        let (mut plan, sources) = prepared(root);
        let refusal = |name: &str, seed: &str| {
            let error = seed_sources(root, &plan, &declared(name, seed)).expect_err("refused seed");
            assert_eq!(error.status, 2, "{error}");
            error.kind
        };
        assert_eq!(refusal("tool", &"0".repeat(40)), "source-seed-object");
        let tree = git(&source.bare, &["mktree"]);
        assert_eq!(refusal("tool", &tree), "source-seed-type");

        // The host finds the file under any letter case, and so does Git.
        for (name, content) in [
            (r"objects\info\ALTERNATES", "C:/elsewhere/objects\n"),
            ("commondir", "../other\n"),
        ] {
            let path = source.bare.join(name);
            fs::create_dir_all(path.parent().expect("folder")).expect("folder");
            fs::write(&path, content).expect("loan");
            assert_eq!(refusal("tool", &source.seed), "source-seed-path", "{name}");
            fs::remove_file(path).expect("removed loan");
        }
        let config = source.bare.join("config");
        let kept = fs::read_to_string(&config).expect("config");
        for section in ["[remote \"origin\"]", " [Include]", "[url \"x\"]"] {
            fs::write(&config, format!("{kept}{section}\n")).expect("changed config");
            assert_eq!(
                refusal("tool", &source.seed),
                "source-seed-path",
                "{section}"
            );
        }
        fs::write(&config, kept).expect("restored config");

        // Without its new repository a seed is refused before its source is judged.
        for name in ["linked.git", "open.git"] {
            fs::create_dir(sources.join(name)).expect("new bare");
        }
        let loops = source.bare.parent().expect("sources");
        junction(&loops.join("linked.git"), &source.bare);
        assert_eq!(refusal("linked", &source.seed), "source-seed-path");
        folder(loops, "open.git", &open_folder());
        assert_eq!(refusal("open", &source.seed), "source-seed-owner");

        seed_sources(root, &plan, &declared("tool", &source.seed)).expect("the source is sound");

        // A reader of the folder changes nothing, and is refused all the same.
        let beta = folder(&root.join(".var").join("loops"), "beta", &private());
        folder(&beta, "src", &shared());
        plan.document["loop"] = json!("beta");
        let error = seed_sources(root, &plan, &declared("tool", &source.seed))
            .expect_err("a readable folder of sources");
        assert_eq!((error.status, error.kind), (2, "source-seed-owner"));
        assert!(error.detail.contains("access-policy-mismatch"), "{error}");
    }

    /// ´test:unit:windows-seed-cleanup-removes-read-only-objects-but-no-link´
    #[test]
    fn windows_seed_cleanup_removes_read_only_objects_but_no_link() {
        use_host_git();
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let source = source(root, "alpha", "tool");
        let (plan, sources) = prepared(root);
        let declared = declared("tool", &source.seed);
        seed_sources(root, &plan, &declared).expect("seeded source");
        let bare = sources.join("tool.git");
        let read_only = fs::read_dir(bare.join("objects").join("pack"))
            .expect("packs")
            .filter(|entry| {
                let entry = entry.as_ref().expect("pack");
                entry
                    .metadata()
                    .expect("attributes")
                    .permissions()
                    .readonly()
            })
            .count();
        assert!(read_only > 0, "Git protects its packs");
        cleanup_created(&sources, &declared).expect("removed tree");
        assert!(!bare.exists());

        let kept = folder(root, "kept", &private());
        fs::write(kept.join("file"), b"kept").expect("content");
        fs::create_dir(&bare).expect("second bare");
        junction(&bare.join("link"), &kept);
        let error = cleanup_created(&sources, &declared).expect_err("a link in the tree");
        assert_eq!((error.status, error.kind), (2, "source-seed-cleanup"));
        assert_eq!(fs::read(kept.join("file")).expect("content"), b"kept");
    }
}
