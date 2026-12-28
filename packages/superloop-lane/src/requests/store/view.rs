//! A door-only projection view scoped to one thread's held request lock.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};

use request_core::Collection;

/// Device and inode number of the held lock file.
#[cfg(unix)]
type Key = (u64, u64);
/// Volume and 128-bit file number of the held lock file.
#[cfg(windows)]
type Key = superloop_cli_common::platform::dir::FileIdentity;
struct Slot {
    key: Key,
    active: bool,
    collection: Option<Arc<Collection>>,
    tokens: BTreeMap<String, String>,
}
thread_local! {
    static ACTIVE: RefCell<Vec<Weak<Mutex<Slot>>>> = const { RefCell::new(Vec::new()) };
}

/// Moving the guard cannot move the thread-local view. Dropping it anywhere
/// invalidates the original thread's slot before the file lock is released.
pub(super) struct Guard(Arc<Mutex<Slot>>);
impl std::fmt::Debug for Guard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CollectionView")
            .finish_non_exhaustive()
    }
}

impl Guard {
    pub(super) fn acquired(key: Key) -> Self {
        let slot = Arc::new(Mutex::new(Slot {
            key,
            active: true,
            collection: None,
            tokens: BTreeMap::new(),
        }));
        ACTIVE.with(|active| {
            let mut active = active.borrow_mut();
            active.retain(|slot| slot.strong_count() != 0);
            active.push(Arc::downgrade(&slot));
        });
        Self(slot)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.active = false;
        slot.collection = None;
        slot.tokens.clear();
    }
}

fn current(key: Key) -> Option<Arc<Mutex<Slot>>> {
    ACTIVE.with(|active| {
        active.borrow().iter().rev().find_map(|weak| {
            let slot = weak.upgrade()?;
            let matches = {
                let value = slot.lock().ok()?;
                value.active && value.key == key
            };
            matches.then_some(slot)
        })
    })
}

pub(super) fn get(key: Key) -> Option<Arc<Collection>> {
    current(key)?.lock().ok()?.collection.clone()
}

pub(super) fn token(key: Key, id: &str) -> Option<String> {
    current(key)?.lock().ok()?.tokens.get(id).cloned()
}

pub(super) fn replace(key: Key, collection: Option<Arc<Collection>>) {
    if let Some(slot) = current(key)
        && let Ok(mut slot) = slot.lock()
    {
        slot.collection = collection;
        slot.tokens.clear();
    }
}

pub(super) fn replace_with_tokens(
    key: Key,
    collection: Arc<Collection>,
    tokens: BTreeMap<String, String>,
) {
    if let Some(slot) = current(key)
        && let Ok(mut slot) = slot.lock()
    {
        slot.collection = Some(collection);
        slot.tokens = tokens;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key of an open file, as the store derives it from the held lock file.
    #[cfg(unix)]
    fn key_of(file: &std::fs::File) -> Key {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = file.metadata().expect("lock metadata");
        (metadata.dev(), metadata.ino())
    }

    /// Key of an open file, as the store derives it from the held lock file.
    #[cfg(windows)]
    fn key_of(file: &std::fs::File) -> Key {
        use std::os::windows::io::AsHandle as _;
        superloop_cli_common::platform::dir::identity(file.as_handle()).expect("lock identity")
    }

    /// ´test:unit:collection-view-ends-with-its-hold-and-tracks-commits´
    #[test]
    fn collection_view_ends_with_its_hold_and_tracks_commits() {
        let file = tempfile::tempfile().expect("lock file");
        let key = key_of(&file);
        let guard = Guard::acquired(key);
        assert!(get(key).is_none());
        let first = Arc::new(Collection::default());
        replace(key, Some(first.clone()));
        assert!(Arc::ptr_eq(&get(key).expect("first view"), &first));
        let next = Arc::new(Collection {
            revision: 2,
            ..Collection::default()
        });
        replace(key, Some(next.clone()));
        assert!(Arc::ptr_eq(&get(key).expect("committed view"), &next));
        drop(guard);
        assert!(get(key).is_none(), "released view must not escape its hold");
        let _next = Guard::acquired(key);
        assert!(get(key).is_none(), "a new hold must read the owner again");
    }

    /// ´test:unit:collection-view-is-separate-for-shared-holds-and-threads´
    #[test]
    fn collection_view_is_separate_for_shared_holds_and_threads() {
        let files = [(); 2].map(|()| tempfile::tempfile().expect("lock file"));
        let [key, other_key] = files.each_ref().map(key_of);
        let first = Guard::acquired(key);
        replace(key, Some(Arc::new(Collection::default())));
        let other = Guard::acquired(other_key);
        assert!(get(other_key).is_none(), "another lock has no view");
        assert_eq!(get(key).expect("first lock retained").revision, 0);
        drop(other);
        let second = Guard::acquired(key);
        assert!(get(key).is_none(), "each shared hold starts empty");
        replace(
            key,
            Some(Arc::new(Collection {
                revision: 7,
                ..Collection::default()
            })),
        );
        drop(second);
        assert_eq!(get(key).expect("first hold retained").revision, 0);
        std::thread::spawn(move || {
            assert!(get(key).is_none(), "a moved guard carries no view");
            drop(first);
        })
        .join()
        .expect("guard drop on another thread");
        assert!(get(key).is_none(), "cross-thread drop retires the view");
    }

    /// The key follows the file and not its name: a second handle finds the
    /// view, and a new file under the old name does not.
    /// ´test:unit:windows-collection-view-follows-the-lock-file-identity´
    #[cfg(windows)]
    #[test]
    fn windows_collection_view_follows_the_lock_file_identity() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("door-requests.lock");
        let held = std::fs::File::create(&path).expect("lock file");
        let _guard = Guard::acquired(key_of(&held));
        replace(key_of(&held), Some(Arc::new(Collection::default())));
        let again = std::fs::File::open(&path).expect("second handle");
        assert!(get(key_of(&again)).is_some(), "same file, same view");
        std::fs::rename(&path, directory.path().join("moved.lock")).expect("move held file");
        let replaced = std::fs::File::create(&path).expect("replacement");
        assert!(get(key_of(&replaced)).is_none(), "same name, other file");
    }
}
