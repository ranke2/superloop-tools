//! The loop registry: one `*.env` file per loop naming the loop and the
//! working directory its sessions are recorded under.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// Reads every `*.env` file of a registry directory, in name order, and maps
/// each `LOOP_NAME` to its `LOOP_CWD`; a file without both is skipped and a
/// later file wins a repeated name.
///
/// # Errors
///
/// Returns the error of a directory or file that cannot be read.
pub fn read_registry(directory: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "env") && path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    let mut loops = BTreeMap::new();
    for path in files {
        let text = fs::read_to_string(&path)?;
        let values = parse_env(&text);
        if let (Some(name), Some(cwd)) = (values.get("LOOP_NAME"), values.get("LOOP_CWD"))
            && !name.is_empty()
            && !cwd.is_empty()
        {
            loops.insert(name.clone(), cwd.clone());
        }
    }
    Ok(loops)
}

/// Parses `KEY=VALUE` lines, skipping comments and lines without `=`, and
/// trims whitespace and surrounding quote characters from each value.
#[must_use]
pub fn parse_env(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| {
            (
                key.trim().to_owned(),
                value.trim().trim_matches(['"', '\'']).to_owned(),
            )
        })
        .collect()
}

/// The harness's project directory name for a working directory: every
/// character other than an ASCII letter or digit becomes `-`.
#[must_use]
pub fn project_slug(cwd: &str) -> String {
    cwd.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// The form in which two folder or file names are compared: the name itself,
/// since the host tells names apart by their bytes.
#[cfg(unix)]
pub(crate) const fn folder_key(name: &str) -> Cow<'_, str> {
    Cow::Borrowed(name)
}

/// The form in which two folder or file names are compared: lower case, since
/// the host takes names that differ only in case for one, and the harness
/// records the drive letter in either. A slug and every name the program
/// writes hold ASCII alone.
#[cfg(windows)]
pub(crate) fn folder_key(name: &str) -> Cow<'_, str> {
    Cow::Owned(name.to_ascii_lowercase())
}

/// The loop's own project folder followed by its worktree folders in name
/// order.
///
/// A worktree folder has the loop slug, the harness marker and a nonempty
/// remainder. The longest matching registered slug owns a folder.
///
/// # Errors
///
/// Returns the error of a projects directory that cannot be listed.
pub fn project_folders(
    projects: &Path,
    slug: &str,
    registered: &[String],
) -> io::Result<Vec<String>> {
    let own = folder_key(slug);
    let registered: Vec<_> = registered.iter().map(|slug| folder_key(slug)).collect();
    let marker = format!("{own}--claude-worktrees-");
    let mut worktrees = Vec::new();
    for entry in fs::read_dir(projects)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let key = folder_key(name);
        let belongs = key == own
            || key
                .strip_prefix(&marker)
                .is_some_and(|rest| !rest.is_empty());
        if !belongs {
            continue;
        }
        let longest = registered
            .iter()
            .filter(|candidate| {
                key == **candidate
                    || key
                        .strip_prefix(&format!("{candidate}--claude-worktrees-"))
                        .is_some_and(|rest| !rest.is_empty())
            })
            .map(|candidate| candidate.len())
            .max();
        if longest == Some(slug.len()) && key != own {
            worktrees.push(name.to_owned());
        }
    }
    worktrees.sort();
    let mut folders = Vec::with_capacity(worktrees.len() + 1);
    folders.push(slug.to_owned());
    folders.extend(worktrees);
    Ok(folders)
}
