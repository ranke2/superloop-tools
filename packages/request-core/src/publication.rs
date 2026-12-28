//! Numbered, no-replace file publication beneath a caller-pinned directory.
//!
//! This is storage mechanics only. Callers remain responsible for identity,
//! authority, envelope validation, and discovery of unfinished operations.

use std::fs::File;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use nix::fcntl::{OFlag, RenameFlags, openat, renameat2};
#[cfg(unix)]
use nix::sys::stat::Mode;

#[cfg(windows)]
use superloop_cli_common::platform::publish::{Existing, PublishError, publish};

#[cfg(windows)]
use crate::directory::{create_private, declared_durability, publication_failure, representable};
use crate::{COLLECTION_STORAGE_CAP, Directory, Error, transaction};

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn storage(error: impl std::fmt::Display) -> Error {
    Error::new("requests-storage", error.to_string())
}

fn stem_name(stem: &str) -> Result<(), Error> {
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.contains('/')
        || stem.as_bytes().contains(&0)
        || stem.len() > 200
    {
        return Err(Error::new(
            "requests-storage",
            "revision stem is not a bounded basename",
        ));
    }
    #[cfg(windows)]
    representable(&slot(stem, 0))?;
    Ok(())
}

fn slot(stem: &str, number: u64) -> String {
    format!("{stem}.{number}")
}

/// Create one owner-only staging file, or report that its name is occupied.
#[cfg(unix)]
fn create_staged(directory: &Directory, name: &str) -> Result<Option<File>, Error> {
    match openat(
        directory,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    ) {
        Ok(descriptor) => Ok(Some(File::from(descriptor))),
        Err(nix::errno::Errno::EEXIST) => Ok(None),
        Err(error) => Err(storage(error)),
    }
}

/// Create one staging file with its finished owner-only rule, or report that its
/// name is occupied.
#[cfg(windows)]
fn create_staged(directory: &Directory, name: &str) -> Result<Option<File>, Error> {
    create_private(directory, name).map_err(storage)
}

/// Give a staged name its revision name, or report that the slot is occupied.
#[cfg(unix)]
fn rename_new(directory: &Directory, from: &str, to: &str) -> Result<bool, Error> {
    match renameat2(
        directory,
        from,
        directory,
        to,
        RenameFlags::RENAME_NOREPLACE,
    ) {
        Ok(()) => Ok(true),
        Err(nix::errno::Errno::EEXIST) => Ok(false),
        Err(error) => Err(storage(error)),
    }
}

/// Give a staged name its revision name, or report that the slot is occupied. The
/// entry's write-through is requested only; the caller has asked for a declared
/// durability before.
#[cfg(windows)]
fn rename_new(directory: &Directory, from: &str, to: &str) -> Result<bool, Error> {
    match publish(
        directory.held(),
        from.as_ref(),
        to.as_ref(),
        Existing::Refuse,
        true,
    ) {
        Ok(_requested) => Ok(true),
        Err(PublishError::Exists) => Ok(false),
        Err(error) => Err(publication_failure(&error)),
    }
}

/// A complete file-synced candidate that has no authoritative revision name.
pub struct Prepared<'a> {
    directory: &'a Directory,
    temporary: Option<String>,
    destination: String,
    predecessor: Option<String>,
    file: File,
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.temporary.take() {
            transaction::discard(self.directory, &name);
        }
    }
}

/// Stage complete bytes for revision zero, or for the successor of `expected`.
///
/// `stem` is one bounded basename inside a caller-owned, pinned directory. The
/// returned candidate is invisible to revision readers until `publish` wins.
/// No claim about the meaning of its bytes is made here.
///
/// # Errors
/// Refuses an unsafe stem, exhausted revision number, oversized bytes, or a
/// failed file creation, write, permission change, or file sync.
pub fn prepare<'a>(
    directory: &'a Directory,
    stem: &str,
    expected: Option<u64>,
    bytes: &[u8],
) -> Result<Prepared<'a>, Error> {
    prepare_with_sync(directory, stem, expected, bytes, File::sync_all)
}

fn prepare_with_sync<'a>(
    directory: &'a Directory,
    stem: &str,
    expected: Option<u64>,
    bytes: &[u8],
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> Result<Prepared<'a>, Error> {
    stem_name(stem)?;
    if bytes.len() as u64 > COLLECTION_STORAGE_CAP {
        return Err(Error::new("requests-storage", "revision exceeds cap"));
    }
    if !directory.metadata().map_err(storage)?.is_dir() {
        return Err(Error::new(
            "requests-storage",
            "revision parent is not a directory",
        ));
    }
    let number = match expected {
        Some(number) => number
            .checked_add(1)
            .ok_or_else(|| Error::new("requests-storage", "revision number exhausted"))?,
        None => 0,
    };
    let predecessor = expected.map(|number| slot(stem, number));
    let destination = slot(stem, number);
    #[cfg(windows)]
    declared_durability(directory)?;
    let (temporary, file) = (0..16)
        .find_map(|_| {
            let name = format!(
                ".request-revision-{}-{}",
                std::process::id(),
                STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            );
            create_staged(directory, &name)
                .map(|created| created.map(|file| (name, file)))
                .transpose()
        })
        .ok_or_else(|| Error::new("requests-storage", "revision staging names exhausted"))??;
    let mut staged = Prepared {
        directory,
        temporary: Some(temporary),
        destination,
        predecessor,
        file,
    };
    #[cfg(unix)]
    staged
        .file
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(storage)?;
    staged
        .file
        .write_all(bytes)
        .and_then(|()| sync(&staged.file))
        .map_err(storage)?;
    Ok(staged)
}

impl Prepared<'_> {
    /// Publish at the expected successor without replacing an occupied slot.
    ///
    /// The predecessor's directory barrier is completed before publication;
    /// this may repeat a barrier already paid by a live producer. An occupied
    /// successor is a conflict. After a successful rename, a failed directory
    /// sync is uncertain: the caller must read that slot and complete its
    /// barrier before acting on its contents or retrying an external effect.
    ///
    /// # Errors
    /// Refuses a missing or unsafe predecessor, a competing publication, an
    /// I/O failure before rename, or an uncertain directory sync after rename.
    pub fn publish(self) -> Result<(), Error> {
        let directory = self.directory;
        #[cfg(windows)]
        declared_durability(directory)?;
        self.publish_with_syncs(|| directory.sync_all(), || directory.sync_all())
    }

    fn publish_with_syncs(
        mut self,
        sync_predecessor: impl FnOnce() -> io::Result<()>,
        sync_after: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), Error> {
        if let Some(predecessor) = &self.predecessor {
            if transaction::snapshot(self.directory, predecessor)?.is_none() {
                return Err(Error::new(
                    "requests-conflict",
                    "revision predecessor is absent",
                ));
            }
            sync_predecessor().map_err(storage)?;
        }
        let Some(temporary) = self.temporary.as_deref() else {
            return Err(Error::new(
                "requests-storage",
                "revision candidate has no staging name",
            ));
        };
        if !rename_new(self.directory, temporary, &self.destination)? {
            return Err(Error::new("requests-conflict", "revision slot is occupied"));
        }
        self.temporary = None;
        sync_after().map_err(|error| Error::new("requests-commit-uncertain", error.to_string()))
    }
}

/// Read exactly one numbered revision and complete its directory barrier.
///
/// A missing name is absence, including when a candidate exists only under
/// its temporary name. This operation does not choose the latest revision or
/// validate an envelope; a future caller must do both before using authority.
///
/// # Errors
/// Refuses an unsafe stem, invalid file custody, oversized bytes, or I/O error.
pub fn read_durable(
    directory: &Directory,
    stem: &str,
    number: u64,
) -> Result<Option<Vec<u8>>, Error> {
    stem_name(stem)?;
    #[cfg(windows)]
    declared_durability(directory)?;
    let bytes = transaction::read(directory, &slot(stem, number))?;
    if bytes.is_some() {
        directory.sync_all().map_err(storage)?;
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use std::cell::Cell;
    use std::fs::{self, File};
    use std::io::{self, Write as _};
    use std::path::Path;
    use std::sync::{Arc, Barrier};
    use std::time::Instant;

    use super::{prepare, read_durable};

    /// ´test:unit:unfinished-candidate-has-no-revision-name´
    #[test]
    fn unfinished_candidate_has_no_revision_name() {
        let root = tempfile::tempdir().expect("root");
        let directory = File::open(root.path()).expect("directory");
        let candidate = prepare(&directory, "request.rev", None, b"complete").expect("stage");
        assert_eq!(
            read_durable(&directory, "request.rev", 0).expect("read"),
            None
        );
        drop(candidate);
        assert_eq!(
            read_durable(&directory, "request.rev", 0).expect("read"),
            None
        );
        assert_eq!(fs::read_dir(root.path()).expect("entries").count(), 0);
    }

    /// ´test:unit:two-prepared-writers-have-one-winning-slot´
    #[test]
    fn two_prepared_writers_have_one_winning_slot() {
        let root = tempfile::tempdir().expect("root");
        let barrier = Arc::new(Barrier::new(2));
        let mut writers = Vec::new();
        for writer in 0..2 {
            let path = root.path().to_owned();
            let barrier = Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || {
                let directory = File::open(path);
                let bytes = format!("writer-{writer}");
                let candidate = directory
                    .as_ref()
                    .map(|dir| prepare(dir, "request.rev", None, bytes.as_bytes()));
                barrier.wait();
                candidate.expect("directory").expect("stage").publish()
            }));
        }
        let outcomes: Vec<_> = writers
            .into_iter()
            .map(|writer| writer.join().expect("writer"))
            .collect();
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|outcome| outcome.as_ref().err())
                .map(|error| error.class)
                .collect::<Vec<_>>(),
            ["requests-conflict"]
        );
        let directory = File::open(root.path()).expect("directory");
        let winner = read_durable(&directory, "request.rev", 0)
            .expect("read")
            .expect("winner");
        assert!(winner == b"writer-0" || winner == b"writer-1");
    }

    /// ´test:unit:post-rename-sync-failure-is-uncertain-and-reader-finishes-barrier´
    #[test]
    fn post_rename_sync_failure_is_uncertain_and_reader_finishes_barrier() {
        let root = tempfile::tempdir().expect("root");
        let directory = File::open(root.path()).expect("directory");
        let candidate = prepare(&directory, "request.rev", None, b"complete").expect("stage");
        let error = candidate
            .publish_with_syncs(
                || directory.sync_all(),
                || Err(io::Error::other("injected directory sync failure")),
            )
            .expect_err("uncertain");
        assert_eq!(error.class, "requests-commit-uncertain");
        assert_eq!(
            read_durable(&directory, "request.rev", 0).expect("barrier"),
            Some(b"complete".to_vec())
        );
        let contender = prepare(&directory, "request.rev", None, b"other").expect("stage");
        assert_eq!(
            contender.publish().expect_err("occupied").class,
            "requests-conflict"
        );
    }

    /// ´test:unit:successor-requires-predecessor-and-old-slot-stays-occupied´
    #[test]
    fn successor_requires_predecessor_and_old_slot_stays_occupied() {
        let root = tempfile::tempdir().expect("root");
        let directory = File::open(root.path()).expect("directory");
        let orphan = prepare(&directory, "request.rev", Some(0), b"orphan").expect("stage");
        assert_eq!(
            orphan.publish().expect_err("orphan").class,
            "requests-conflict"
        );
        prepare(&directory, "request.rev", None, b"first")
            .expect("stage")
            .publish()
            .expect("publish");
        prepare(&directory, "request.rev", Some(0), b"second")
            .expect("stage")
            .publish()
            .expect("publish");
        let stale = prepare(&directory, "request.rev", Some(0), b"stale").expect("stage");
        assert_eq!(
            stale.publish().expect_err("occupied").class,
            "requests-conflict"
        );
        assert_eq!(
            read_durable(&directory, "request.rev", 0).expect("read"),
            Some(b"first".to_vec())
        );
        assert_eq!(
            read_durable(&directory, "request.rev", 1).expect("read"),
            Some(b"second".to_vec())
        );
    }

    /// ´test:unit:publication-sequence-measurement´
    #[test]
    #[ignore = "filesystem publication wall observation; run explicitly on the target filesystem"]
    fn publication_sequence_measurement() {
        let root = tempfile::tempdir().expect("root");
        let directory = File::open(root.path()).expect("directory");
        for (number, expected) in [(0, None), (1, Some(0)), (2, Some(1))] {
            let file_sync_ns = Cell::new(0);
            let predecessor_sync_ns = Cell::new(0);
            let parent_sync_ns = Cell::new(0);
            let candidate = super::prepare_with_sync(
                &directory,
                "request.rev",
                expected,
                b"sample revision",
                |file| {
                    let before = Instant::now();
                    let result = file.sync_all();
                    file_sync_ns.set(before.elapsed().as_nanos());
                    result
                },
            )
            .expect("stage");
            let before = Instant::now();
            candidate
                .publish_with_syncs(
                    || {
                        let before = Instant::now();
                        let result = directory.sync_all();
                        predecessor_sync_ns.set(before.elapsed().as_nanos());
                        result
                    },
                    || {
                        let before = Instant::now();
                        let result = directory.sync_all();
                        parent_sync_ns.set(before.elapsed().as_nanos());
                        result
                    },
                )
                .expect("publish");
            let published = before.elapsed();
            writeln!(
                &mut io::stderr().lock(),
                "publication revision={number} position={} file_sync_ns={} predecessor_dir_sync_ns={} parent_dir_sync_ns={} publish_wall_ns={}",
                if number == 2 {
                    "after_reply"
                } else {
                    "before_reply"
                },
                file_sync_ns.get(),
                predecessor_sync_ns.get(),
                parent_sync_ns.get(),
                published.as_nanos()
            )
            .expect("measurement output");
        }
        measure_contended(root.path());
    }

    fn measure_contended(path: &Path) {
        let barrier = Arc::new(Barrier::new(2));
        let mut writers = Vec::new();
        for writer in 0..2 {
            let path = path.to_owned();
            let barrier = Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || {
                    let directory = File::open(path);
                    let file_sync_ns = Cell::new(0);
                    let predecessor_sync_ns = Cell::new(0);
                    let parent_sync_ns = Cell::new(0);
                    let candidate = directory.as_ref().map(|dir| {
                        super::prepare_with_sync(
                            dir,
                            "request.rev",
                            Some(2),
                            format!("contender-{writer}").as_bytes(),
                            |file| {
                                let before = Instant::now();
                                let result = file.sync_all();
                                file_sync_ns.set(before.elapsed().as_nanos());
                                result
                            },
                        )
                    });
                    barrier.wait();
                    let candidate = candidate.expect("directory").expect("stage");
                    let directory = directory.as_ref().expect("prepared directory");
                    let before = Instant::now();
                    let outcome = candidate.publish_with_syncs(
                        || {
                            let before = Instant::now();
                            let result = directory.sync_all();
                            predecessor_sync_ns.set(before.elapsed().as_nanos());
                            result
                        },
                        || {
                            let before = Instant::now();
                            let result = directory.sync_all();
                            parent_sync_ns.set(before.elapsed().as_nanos());
                            result
                        },
                    );
                    writeln!(
                        &mut io::stderr().lock(),
                        "publication contender={writer} result={} file_sync_ns={} predecessor_dir_sync_ns={} parent_dir_sync_ns={} publish_wall_ns={}",
                        if outcome.is_ok() { "won" } else { "conflict" },
                        file_sync_ns.get(),
                        predecessor_sync_ns.get(),
                        parent_sync_ns.get(),
                        before.elapsed().as_nanos()
                    )
                    .expect("measurement output");
                    outcome
                }));
        }
        assert_eq!(
            writers
                .into_iter()
                .flat_map(|writer| writer.join().expect("writer"))
                .count(),
            1
        );
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs;
    use std::io::{self, Write as _};

    use super::{Prepared, create_staged, prepare, read_durable};
    use crate::{Directory, transaction};

    /// A finished candidate for one slot, staged as `prepare` does after its
    /// durability question.
    fn candidate<'a>(
        directory: &'a Directory,
        name: &str,
        slot: u64,
        bytes: &[u8],
    ) -> Prepared<'a> {
        let mut file = create_staged(directory, name)
            .expect("staging")
            .expect("free staging name");
        file.write_all(bytes).expect("staged bytes");
        Prepared {
            directory,
            temporary: Some(name.to_owned()),
            destination: super::slot("request.rev", slot),
            predecessor: slot
                .checked_sub(1)
                .map(|before| super::slot("request.rev", before)),
            file,
        }
    }

    /// ´test:unit:windows-publication-refuses-undeclared-durability-and-stages-nothing´
    #[test]
    fn windows_publication_refuses_undeclared_durability_and_stages_nothing() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        for expected in [None, Some(0)] {
            assert_eq!(
                prepare(&directory, "request.rev", expected, b"complete")
                    .err()
                    .expect("publication refusal")
                    .to_string(),
                "durability-undeclared: request publication requires a declared durability for directory entries"
            );
        }
        assert_eq!(
            prepare(&directory, "con", None, b"complete")
                .err()
                .expect("device name")
                .class,
            "name-not-representable"
        );
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
    }

    /// ´test:unit:windows-revision-effects-keep-the-undeclared-durability-class´
    #[test]
    fn windows_revision_effects_keep_the_undeclared_durability_class() {
        const REFUSAL: &str = "durability-undeclared: request publication requires a declared durability for directory entries";
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        fs::write(directory.child("request.rev.0"), b"old").expect("revision");
        assert_eq!(
            read_durable(&directory, "request.rev", 0)
                .expect_err("read refusal")
                .to_string(),
            REFUSAL
        );
        for slot in [0, 1] {
            assert_eq!(
                candidate(&directory, "staged", slot, b"new")
                    .publish()
                    .expect_err("publish refusal")
                    .to_string(),
                REFUSAL
            );
            assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 1);
        }
        assert_eq!(
            fs::read(directory.child("request.rev.0")).expect("revision"),
            b"old"
        );
    }

    /// ´test:unit:windows-occupied-slot-stays-with-its-first-publication´
    #[test]
    fn windows_occupied_slot_stays_with_its_first_publication() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let first = candidate(&directory, "first", 0, b"first");
        let second = candidate(&directory, "second", 0, b"second");
        assert!(
            create_staged(&directory, "FIRST")
                .expect("occupied staging name")
                .is_none()
        );
        first
            .publish_with_syncs(|| Ok(()), || Ok(()))
            .expect("free slot");
        assert_eq!(
            second
                .publish_with_syncs(|| Ok(()), || Ok(()))
                .expect_err("occupied slot")
                .class,
            "requests-conflict"
        );
        assert_eq!(
            transaction::read(&directory, "request.rev.0"),
            Ok(Some(b"first".to_vec()))
        );
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 1);
    }

    /// ´test:unit:windows-successor-requires-a-private-predecessor´
    #[test]
    fn windows_successor_requires_a_private_predecessor() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let publish = |slot| {
            candidate(&directory, "staged", slot, b"new").publish_with_syncs(|| Ok(()), || Ok(()))
        };
        assert_eq!(publish(1).expect_err("absent").class, "requests-conflict");
        fs::write(directory.child("request.rev.0"), b"old").expect("inherited rule");
        assert_eq!(publish(1).expect_err("custody").class, "requests-storage");
        fs::remove_file(directory.child("request.rev.0")).expect("remove");
        publish(0).expect("first revision");
        publish(1).expect("successor");
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 2);
    }

    /// ´test:unit:windows-failure-after-the-rename-is-uncertain´
    #[test]
    fn windows_failure_after_the_rename_is_uncertain() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let error = candidate(&directory, "staged", 0, b"complete")
            .publish_with_syncs(|| Ok(()), || Err(io::Error::other("injected failure")))
            .expect_err("uncertain");
        assert_eq!(error.class, "requests-commit-uncertain");
        assert_eq!(
            transaction::read(&directory, "request.rev.0"),
            Ok(Some(b"complete".to_vec()))
        );
    }
}
