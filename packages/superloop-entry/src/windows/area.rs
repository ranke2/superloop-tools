//! Private areas of the service strength on disk.

use super::directory::{Directory, SHARE_ALL};
use super::program::io_refusal;
use super::security::{SecurityDescriptor, access_entries, apply, matches, owner_of};
use super::token;
use super::tree::{self, Privileges};
use crate::area::{LOOPS_FOLDER, LOOPS_PER_OWNER, PARENT_RULE, service_rule};
use crate::entry_mark::{ISSUED_FORM, LoopName, MarkForm, SidText, marks, owner_key};
use crate::refusal::{Refusal, Word};
use crate::token_facts::SYSTEM;
use crate::wire::Reply;
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::INHERIT_ONLY_ACE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
};

/// SID that stands for the owner of an object in its access list.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// Create the folders `names` below the data folder of the host, one by one,
/// and return the last. The flag says whether that one is new. An existing folder must
/// match owner and rule exactly.
///
/// # Errors
/// Returns `data-folder-occupied`, or `path-redirected` for a redirection.
pub fn prepare_root(
    program_data: &Directory,
    names: &[&str],
) -> Result<(Directory, bool), Refusal> {
    // An administrator needs them for an owner that is the system; the system does not.
    let _privileges = Privileges::for_trees()?;
    let rule = SecurityDescriptor::from_sddl(PARENT_RULE)?;
    let mut held: Option<(Directory, bool)> = None;
    for name in names {
        let parent = held.as_ref().map_or(program_data, |(folder, _)| folder);
        held = Some(open_or_create(parent, OsStr::new(name), &rule)?);
    }
    held.ok_or_else(|| Word::Internal.into())
}

/// Create a folder with `rule` or open the existing one, and compare it either way.
/// The flag says whether the folder is new.
fn open_or_create(
    parent: &Directory,
    name: &OsStr,
    rule: &SecurityDescriptor,
) -> Result<(Directory, bool), Refusal> {
    let (folder, new) = match parent.create_child(name, rule)? {
        Some(folder) => (folder, true),
        None => (parent.open_child(name)?, false),
    };
    if !matches(folder.as_handle(), rule)? {
        return Err(Word::DataFolderOccupied.into());
    }
    Ok((folder, new))
}

/// Open the data root and its loops folder, compare owner and rule of both
/// exactly, and return the held loops folder.
///
/// # Errors
/// Returns `data-folder-occupied`, `area-absent` or `path-redirected`.
pub fn check_root(root: &Path) -> Result<Directory, Refusal> {
    let _privileges = Privileges::for_trees()?;
    let rule = SecurityDescriptor::from_sddl(PARENT_RULE)?;
    let root = Directory::open_root(root)?;
    if !matches(root.as_handle(), &rule)? {
        return Err(Word::DataFolderOccupied.into());
    }
    let loops = root.open_child(OsStr::new(LOOPS_FOLDER))?;
    if !matches(loops.as_handle(), &rule)? {
        return Err(Word::DataFolderOccupied.into());
    }
    Ok(loops)
}

/// Create the area of `name` below the held loops folder, or confirm it. The caller
/// admits one creation of `owner` at a time, or two could pass the limit of loops.
///
/// # Errors
/// Returns `area-limit`, `area-mismatch` or `area-create-failed`.
pub fn create(
    loops: &Directory,
    owner: &SidText,
    form: MarkForm,
    name: &LoopName,
) -> Result<Reply, Refusal> {
    match check(loops, owner, form, name) {
        Ok(()) => return Ok(Reply::Exists),
        Err(refusal) if refusal.word == Word::AreaAbsent => {}
        Err(refusal) => return Err(refusal),
    }
    let parent_rule = SecurityDescriptor::from_sddl(PARENT_RULE)?;
    let key = owner_key(owner);
    let (folder, _) = open_or_create(loops, OsStr::new(&key), &parent_rule).map_err(mismatch)?;
    if tree::list(folder.as_handle())?.len() >= LOOPS_PER_OWNER {
        return Err(Word::AreaLimit.into());
    }
    let rule = area_rule(owner, form, name)?;
    // The one creation at a time and the closed parent leave nobody who could have taken the name.
    let area = folder
        .create_child(OsStr::new(name.as_str()), &rule)?
        .ok_or(Word::AreaMismatch)?;
    if !matches(area.as_handle(), &rule)? {
        return Err(Word::AreaCreateFailed.into());
    }
    Ok(Reply::Created)
}

/// Check every component of the area at its handle.
///
/// # Errors
/// Returns `area-absent` or `area-mismatch`.
pub fn check(
    loops: &Directory,
    owner: &SidText,
    form: MarkForm,
    name: &LoopName,
) -> Result<(), Refusal> {
    let folder = owner_folder(loops, owner)?;
    let area = folder
        .open_child(OsStr::new(name.as_str()))
        .map_err(mismatch)?;
    if !matches(area.as_handle(), &area_rule(owner, form, name)?)? {
        return Err(Word::AreaMismatch.into());
    }
    Ok(())
}

/// Folder of one owner with its checked rule.
fn owner_folder(loops: &Directory, owner: &SidText) -> Result<Directory, Refusal> {
    let folder = loops
        .open_child(OsStr::new(&owner_key(owner)))
        .map_err(mismatch)?;
    if !matches(
        folder.as_handle(),
        &SecurityDescriptor::from_sddl(PARENT_RULE)?,
    )? {
        return Err(Word::AreaMismatch.into());
    }
    Ok(folder)
}

fn area_rule(
    owner: &SidText,
    form: MarkForm,
    name: &LoopName,
) -> Result<SecurityDescriptor, Refusal> {
    SecurityDescriptor::from_sddl(&service_rule(&marks(form, owner, name, None).loop_mark))
}

/// Every refusal below the loops folder but an absence or a failed creation says
/// that the area is not the one the service made.
fn mismatch(refusal: Refusal) -> Refusal {
    if matches!(refusal.word, Word::AreaAbsent | Word::AreaCreateFailed) {
        return refusal;
    }
    Refusal {
        os: refusal.os,
        ..Word::AreaMismatch.into()
    }
}

/// Restore the loop folder itself with administrator rights and say what was
/// done. The content is never touched.
///
/// # Errors
/// Returns `setup-not-elevated`, `area-absent` or `area-create-failed`, and
/// `area-mismatch` for an object that the service did not make.
pub fn repair(
    loops: &Directory,
    owner: &SidText,
    name: &LoopName,
) -> Result<&'static str, Refusal> {
    if !token::current_facts()?.elevated {
        return Err(Word::NotElevated.into());
    }
    let _privileges = Privileges::for_trees()?;
    let folder = owner_folder(loops, owner)?;
    let rule = area_rule(owner, ISSUED_FORM, name)?;
    let name = OsStr::new(name.as_str());
    let found = tree::open_child(folder.as_handle(), name, READ_CONTROL | WRITE_DAC, true)
        .map_err(|refusal| {
            if tree::is_absent(&refusal) {
                Word::AreaAbsent.into()
            } else {
                mismatch(refusal)
            }
        })?;
    if found.reparse_point {
        // Only an empty folder becomes a redirection, so no content is lost.
        drop(found);
        tree::remove_single(&folder, name)?;
        let area = folder
            .create_child(name, &rule)?
            .ok_or(Word::AreaCreateFailed)?;
        if !matches(area.as_handle(), &rule)? {
            return Err(Word::AreaCreateFailed.into());
        }
        return Ok("the redirection was removed and an empty area was created");
    }
    if !found.directory || owner_of(found.as_handle())?.as_str() != SYSTEM {
        return Err(Word::AreaMismatch.into());
    }
    if matches(found.as_handle(), &rule)? {
        return Ok("the area already carries its rule; nothing was changed");
    }
    apply(found.as_handle(), &rule)?;
    if !matches(found.as_handle(), &rule)? {
        return Err(Word::AreaCreateFailed.into());
    }
    Ok("the rule of the area folder was restored")
}

/// Number of loop folders of all owners below the held loops folder.
///
/// # Errors
/// Returns `area-read-failed` or `path-redirected`.
pub(super) fn count(loops: &Directory) -> Result<usize, Refusal> {
    let _privileges = Privileges::for_trees()?;
    let mut number = 0;
    for owner in tree::list(loops.as_handle())? {
        number += tree::list(loops.open_child(&owner)?.as_handle())?.len();
    }
    Ok(number)
}

/// Objects of `area` that admit more than the inherited rule, and reparse
/// points. The descent follows none of them.
///
/// # Errors
/// Returns `area-read-failed` when an object cannot be read.
pub fn deviations(area: &Path, loop_mark: &SidText) -> Result<Vec<PathBuf>, Refusal> {
    // An entered process may not open the folders above the area, so the area is
    // opened by its path and not component by component.
    let root: OwnedHandle = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(area)
        .map_err(|error| io_refusal(Word::AreaReadFailed, &error))?
        .into();
    let mut found = Vec::new();
    if deviates(root.as_handle(), loop_mark)? {
        found.push(area.to_owned());
    }
    let mut folders = vec![(area.to_owned(), root)];
    while let Some((path, folder)) = folders.pop() {
        for name in tree::list(folder.as_handle())? {
            let path = path.join(&name);
            let object = tree::open_child(folder.as_handle(), &name, READ_CONTROL, false)?;
            if object.reparse_point || deviates(object.as_handle(), loop_mark)? {
                found.push(path.clone());
            }
            if object.directory && !object.reparse_point {
                let access = FILE_LIST_DIRECTORY;
                let inner = tree::open_child(folder.as_handle(), &name, access, false)?;
                // Another program may have replaced the folder since the first look.
                if inner.reparse_point || !inner.directory {
                    found.push(path);
                } else {
                    folders.push((path, inner.into()));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Whether the object admits anyone but the system and the mark, or lets its owner
/// do more than read the rule.
fn deviates(object: BorrowedHandle<'_>, loop_mark: &SidText) -> Result<bool, Refusal> {
    let entries = access_entries(object).map_err(|refusal| Refusal {
        os: refusal.os,
        ..Word::AreaReadFailed.into()
    })?;
    let Some(entries) = entries else {
        return Ok(true);
    };
    let mut owner_is_bound = false;
    for entry in entries {
        // A refusing entry admits nothing; every unusual type counts as a deviation.
        if entry.kind == 1 {
            continue;
        }
        let Some(sid) = entry.sid() else {
            return Ok(true);
        };
        if sid.as_str() == OWNER_RIGHTS && entry.mask & !READ_CONTROL == 0 {
            owner_is_bound |= u32::from(entry.flags) & INHERIT_ONLY_ACE == 0;
        } else if sid.as_str() != SYSTEM && sid != *loop_mark {
            return Ok(true);
        }
    }
    Ok(!owner_is_bound)
}

#[cfg(test)]
mod tests {
    use super::{check, check_root, create, deviations, prepare_root};
    use crate::area::LOOPS_FOLDER;
    use crate::entry_mark::{ISSUED_FORM, LoopName, SidText};
    use crate::refusal::Word;
    use crate::windows::directory::Directory;
    use crate::windows::security::SecurityDescriptor;
    use crate::windows::token;
    use std::ffi::OsStr;
    use std::fs;

    /// ´test:unit:self-made-data-root-is-refused´
    #[test]
    fn self_made_data_root_is_refused() {
        let folder = tempfile::tempdir().expect("folder");
        let root = folder.path().join("root");
        let absent = check_root(&root).expect_err("absent");
        assert_eq!(absent.word, Word::AreaAbsent);
        fs::create_dir_all(root.join(LOOPS_FOLDER)).expect("folders");
        let refused = check_root(&root).expect_err("foreign rule");
        assert_eq!(refused.word, Word::DataFolderOccupied);
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let refused = prepare_root(&parent, &["root", LOOPS_FOLDER]).expect_err("occupied");
        assert_eq!(refused.word, Word::DataFolderOccupied);
    }

    /// ´test:unit:self-made-area-is-refused´
    #[test]
    fn self_made_area_is_refused() {
        let folder = tempfile::tempdir().expect("folder");
        let loops = Directory::open_root(folder.path()).expect("held folder");
        let owner = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1001").expect("SID");
        let name = LoopName::parse("example-loop").expect("loop");
        let absent = check(&loops, &owner, ISSUED_FORM, &name).expect_err("absent");
        assert_eq!(absent.word, Word::AreaAbsent);
        let key = crate::entry_mark::owner_key(&owner);
        fs::create_dir_all(folder.path().join(key).join("example-loop")).expect("folders");
        for refused in [
            check(&loops, &owner, ISSUED_FORM, &name).expect_err("foreign rule"),
            create(&loops, &owner, ISSUED_FORM, &name).expect_err("foreign rule"),
        ] {
            assert_eq!(refused.word, Word::AreaMismatch);
        }
    }

    /// The user stands in for the mark, because no test process carries one.
    /// ´test:unit:deviating-objects-of-an-area-are-found´
    #[test]
    fn deviating_objects_of_an_area_are_found() {
        let folder = tempfile::tempdir().expect("folder");
        let user = token::current_facts().expect("facts").user;
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let rule = |text: &str| SecurityDescriptor::from_sddl(text).expect("rule");
        let area_rule = rule(&format!(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})(A;OICI;RC;;;OW)"
        ));
        let area = parent
            .create_child(OsStr::new("area"), &area_rule)
            .expect("area")
            .expect("new");
        let place = folder.path().join("area");
        fs::create_dir(place.join("inner")).expect("inner");
        fs::write(place.join("inner").join("file"), []).expect("file");
        assert_eq!(deviations(&place, &user), Ok(Vec::new()));

        for (name, text) in [
            (
                "everyone",
                format!("D:P(A;;FA;;;{user})(A;;FR;;;WD)(A;;RC;;;OW)"),
            ),
            ("ownerless", format!("D:P(A;;FA;;;{user})")),
            ("open-owner", format!("D:P(A;;FA;;;{user})(A;;FA;;;OW)")),
        ] {
            area.create_file(OsStr::new(name), &rule(&text))
                .expect(name);
        }
        let expected = ["everyone", "open-owner", "ownerless"].map(|name| place.join(name));
        assert_eq!(deviations(&place, &user), Ok(expected.to_vec()));
    }
}
