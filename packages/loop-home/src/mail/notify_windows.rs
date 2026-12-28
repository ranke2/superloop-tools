//! Periodic passes stand in for kernel change hints on Windows.
//!
//! The Unix sibling watches held objects and wakes for each change. Here no watch
//! exists, so [`Notifications::degraded`] always holds and the delivery service
//! scans at its fallback interval. That is the normal mode of this host and logs no
//! failure. Every admission still verifies its own filesystem objects.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::dir::{ChangeStamp, change_stamp};

use super::io;
use super::journal::{MailError, Result};

/// `ERROR_TOO_MANY_OPEN_FILES`, `ERROR_NOT_ENOUGH_MEMORY`, `ERROR_OUTOFMEMORY`,
/// `ERROR_NO_SYSTEM_RESOURCES` and `ERROR_COMMITMENT_LIMIT`.
const EXHAUSTED: [i32; 5] = [4, 8, 14, 1450, 1455];

fn resource_exhausted(error: &MailError) -> bool {
    matches!(error, MailError::Io(error) if error.raw_os_error().is_some_and(|code| EXHAUSTED.contains(&code)))
}

/// What a pass compares. A changed access rule or owner moves the change time in it. A
/// writer that keeps its handle open can stay unnoticed until it closes it, which only
/// delays the renewed look at a refused letter; every admission reads the configuration
/// itself.
fn observed(file: &File) -> Result<ChangeStamp> {
    Ok(change_stamp(file.as_handle())?)
}

/// Why a wait ended. The service matches the same cases on every host.
#[expect(dead_code, reason = "without a watch no change names a letter")]
pub(super) enum Change {
    Outbox(PathBuf, String, OsString),
    ReadClose(PathBuf, String, OsString),
    Reconcile,
    Timer,
}

pub(super) struct Notifications {
    reconcile: bool,
    revision: u64,
    configurations: BTreeMap<PathBuf, ChangeStamp>,
}

/// The part of the interface that only a watch gives work. The delivery service
/// calls it on every host.
#[expect(
    clippy::unused_self,
    clippy::unnecessary_wraps,
    reason = "the signatures are those of the watching sibling"
)]
impl Notifications {
    /// Nothing to reopen before a pass.
    pub const fn begin_scan(&self) {}
    /// No path can lose or regain coverage in a pass.
    pub const fn finish_scan(&self) {}
    /// Register nothing: the next pass reads the mailbox itself.
    pub fn add(
        &self,
        _path: &Path,
        _object: &impl AsHandle,
        _sender: Option<String>,
    ) -> Result<()> {
        Ok(())
    }
    /// Never true: no watch covers a mailbox, so maintenance requires another pass.
    pub const fn covers(&self, _path: &Path, _object: &impl AsHandle) -> Result<bool> {
        Ok(false)
    }
    /// Always true: the periodic pass is the only source of changes.
    pub const fn degraded(&self) -> bool {
        true
    }
}

impl Notifications {
    pub const fn new() -> Self {
        Self {
            reconcile: false,
            revision: 0,
            configurations: BTreeMap::new(),
        }
    }
    pub const fn configuration(&self) -> u64 {
        self.revision
    }
    pub const fn invalidate_configuration(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
    pub const fn reconcile(&mut self) {
        self.reconcile = true;
    }
    /// Require another pass when the path no longer names the held object.
    ///
    /// # Errors
    /// Reports a host without resources and a held object that cannot be identified.
    pub fn current(&mut self, path: &Path, held: &impl AsHandle, directory: bool) -> Result<()> {
        let expected = io::identity(held.as_handle())?;
        let matches = match io::absolute(path, directory) {
            Ok(file) => io::identity(file.as_handle())? == expected,
            Err(error) if resource_exhausted(&error) => return Err(error),
            Err(_) => false,
        };
        if !matches {
            self.reconcile();
        }
        Ok(())
    }
    /// Compare a held configuration object with the previous pass.
    pub fn hint(&mut self, path: &Path, file: &File) {
        match observed(file) {
            Ok(identity) => {
                if self
                    .configurations
                    .insert(path.to_owned(), identity)
                    .is_none_or(|prior| prior != identity)
                {
                    self.invalidate_configuration();
                }
            }
            Err(error) => {
                self.invalidate_configuration();
                tracing::debug!(path = %path.display(), reason = %error, "configuration identity unavailable");
            }
        }
    }
    /// Compare the object at a path with the previous pass.
    ///
    /// # Errors
    /// Reports a host without resources. An absent or untrusted path is advisory:
    /// inventory and admission issue their own refusals.
    pub fn path(&mut self, path: &Path, directory: bool) -> Result<()> {
        match io::absolute(path, directory) {
            Ok(file) => {
                self.hint(path, &file);
                self.current(path, &file, directory)
            }
            Err(error) if resource_exhausted(&error) => Err(error),
            Err(error) => {
                tracing::debug!(path = %path.display(), reason = %error, "configuration path unavailable");
                if self.configurations.remove(path).is_some() {
                    self.invalidate_configuration();
                }
                Ok(())
            }
        }
    }
    /// Return at once for a required pass, otherwise sleep until the deadline.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature is that of the watching sibling"
    )]
    pub fn wait(&mut self, timeout: Duration) -> Result<Vec<Change>> {
        if std::mem::take(&mut self.reconcile) {
            return Ok(vec![Change::Reconcile]);
        }
        std::thread::sleep(timeout);
        Ok(vec![Change::Timer])
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Instant, SystemTime};

    use superloop_cli_common::platform::access::{self, AccessPolicy};
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::Principal;

    use super::*;
    use crate::allocations::tests::junction;

    struct Fixture(PathBuf);
    impl Fixture {
        /// # Panics
        /// Panics if the fixture directory cannot be created.
        fn new(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("mail-notify-{label}-{}", std::process::id()));
            fs::create_dir(&root).expect("fixture");
            Self(root)
        }
        /// # Panics
        /// Panics if the directory cannot be created.
        fn directory(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir(&path).expect("fixture directory");
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.0);
        }
    }

    /// # Panics
    /// Panics if the file cannot be written.
    fn write_at(path: &Path, bytes: &[u8], time: SystemTime) {
        fs::write(path, bytes).expect("configuration");
        File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(time))
            .expect("write time");
    }

    /// Look at the path once and report whether the generation advanced.
    ///
    /// # Panics
    /// Panics if the advisory path stops the pass.
    fn advanced(notifications: &mut Notifications, path: &Path, directory: bool) -> bool {
        let before = notifications.configuration();
        notifications
            .path(path, directory)
            .expect("advisory configuration");
        notifications.configuration() != before
    }

    /// A letter that arrives during the wait does not end it, and the interface says
    /// so instead of reporting coverage.
    /// ´claim:loophome:windows-mail-wait-ends-with-the-timer-despite-an-arriving-letter´
    /// ´test:unit:windows-mail-wait-ends-with-the-timer´
    #[test]
    fn windows_mail_wait_ends_with_the_timer() {
        let fixture = Fixture::new("timer");
        let outbox = fixture.directory("outbox");
        let held = io::absolute(&outbox, true).expect("held outbox");
        let mut notifications = Notifications::new();
        notifications
            .add(&outbox, &held, Some("alpha".to_owned()))
            .expect("mailbox");
        let letter = outbox.join("beta.01.letter");
        let started = Instant::now();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            fs::write(letter, b"opaque").expect("arrival");
            Instant::now()
        });
        let changes = notifications.wait(Duration::from_secs(1)).expect("timer");
        let ended = Instant::now();
        let arrived = sender.join().expect("sender");
        assert!(arrived < ended, "the letter arrived during the wait");
        // The lower bound leaves room for one timer tick.
        assert!(ended.duration_since(started) >= Duration::from_millis(950));
        assert!(matches!(changes.as_slice(), [Change::Timer]));
        assert!(notifications.degraded());
        assert!(!notifications.covers(&outbox, &held).expect("coverage"));
    }

    /// ´claim:loophome:windows-mail-required-pass-skips-the-wait-once´
    /// ´test:unit:windows-mail-required-pass-skips-the-wait-once´
    #[test]
    fn windows_mail_required_pass_skips_the_wait_once() {
        let mut notifications = Notifications::new();
        notifications.reconcile();
        let started = Instant::now();
        let changes = notifications.wait(Duration::from_secs(60)).expect("pass");
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(matches!(changes.as_slice(), [Change::Reconcile]));
        assert!(matches!(
            notifications
                .wait(Duration::ZERO)
                .expect("timer")
                .as_slice(),
            [Change::Timer]
        ));
    }

    /// Each change differs from the previous state in one compared part only.
    /// ´claim:loophome:windows-mail-next-pass-detects-a-changed-configuration´
    /// ´test:unit:windows-mail-next-pass-detects-a-changed-configuration´
    #[test]
    fn windows_mail_next_pass_detects_a_changed_configuration() {
        let fixture = Fixture::new("configuration");
        let path = fixture.0.join("loop.toml");
        let early = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let late = early + Duration::from_secs(1);
        let mut notifications = Notifications::new();
        write_at(&path, b"first", early);
        assert!(advanced(&mut notifications, &path, false), "first sight");
        assert!(!advanced(&mut notifications, &path, false), "unchanged");
        write_at(&path, b"longer", early);
        assert!(advanced(&mut notifications, &path, false), "length");
        write_at(&path, b"LONGER", late);
        assert!(advanced(&mut notifications, &path, false), "write time");
        let second = fixture.0.join("second");
        fs::hard_link(&path, &second).expect("second name");
        assert!(advanced(&mut notifications, &path, false), "added name");
        fs::remove_file(&second).expect("single name");
        assert!(advanced(&mut notifications, &path, false), "removed name");
        let replacement = fixture.0.join("replacement");
        write_at(&replacement, b"longer", late);
        fs::rename(&replacement, &path).expect("replace");
        assert!(advanced(&mut notifications, &path, false), "identity");
        fs::remove_file(&path).expect("remove");
        assert!(advanced(&mut notifications, &path, false), "disappearance");
        assert!(!advanced(&mut notifications, &path, false), "still absent");
        write_at(&path, b"longer", late);
        assert!(advanced(&mut notifications, &path, false), "return");
        assert!(matches!(
            notifications
                .wait(Duration::ZERO)
                .expect("timer")
                .as_slice(),
            [Change::Timer]
        ));
    }

    /// A rule moves only the change time.
    /// ´claim:loophome:windows-mail-next-pass-detects-a-changed-rule-alone´
    /// ´test:unit:windows-mail-next-pass-detects-a-changed-rule´
    #[test]
    fn windows_mail_next_pass_detects_a_changed_rule() {
        let fixture = Fixture::new("rule");
        let path = fixture.0.join("loop.toml");
        let root = Dir::open_root_with(&fixture.0, Access::Write).expect("held fixture");
        drop(io::create_new(&root, "loop.toml").expect("private file"));
        let mut notifications = Notifications::new();
        assert!(advanced(&mut notifications, &path, false), "first sight");
        let managed = root
            .open_file("loop.toml".as_ref(), Access::Manage)
            .expect("managed file");
        let readable = AccessPolicy::owner_and_readers(
            Principal::current().expect("identity"),
            Principal::administrators().expect("group"),
        );
        // Two changes within one tick of the host's clock carry the same time.
        std::thread::sleep(Duration::from_millis(100));
        access::apply(managed.as_handle(), &readable).expect("changed rule");
        drop(managed);
        assert!(advanced(&mut notifications, &path, false), "rule alone");
        assert!(!advanced(&mut notifications, &path, false), "unchanged");
    }

    /// Worker discovery compares directories, whose write time follows their entries.
    /// ´claim:loophome:windows-mail-next-pass-detects-a-new-directory-entry´
    /// ´test:unit:windows-mail-next-pass-detects-a-new-directory-entry´
    #[test]
    fn windows_mail_next_pass_detects_a_new_directory_entry() {
        let fixture = Fixture::new("entry");
        let workers = fixture.directory("workers");
        let mut notifications = Notifications::new();
        assert!(advanced(&mut notifications, &workers, true));
        assert!(!advanced(&mut notifications, &workers, true));
        // Two changes within one tick of the host's clock carry the same time.
        std::thread::sleep(Duration::from_millis(100));
        fs::create_dir(workers.join("build-1")).expect("new worker");
        assert!(advanced(&mut notifications, &workers, true));
    }

    /// ´claim:loophome:windows-mail-replaced-mailbox-requires-another-pass´
    /// ´test:unit:windows-mail-replaced-mailbox-requires-another-pass´
    #[test]
    fn windows_mail_replaced_mailbox_requires_another_pass() {
        let fixture = Fixture::new("replaced");
        let mailbox = fixture.directory("mailbox");
        let other = fixture.directory("other");
        let held = io::absolute(&mailbox, true).expect("held mailbox");
        let mut notifications = Notifications::new();
        for (path, required) in [
            (&mailbox, false),
            (&other, true),
            (&fixture.0.join("absent"), true),
        ] {
            notifications
                .current(path, &held, true)
                .expect("identity check");
            let changes = notifications.wait(Duration::ZERO).expect("wait");
            assert_eq!(
                matches!(changes.as_slice(), [Change::Reconcile]),
                required,
                "{}",
                path.display()
            );
        }
    }

    /// ´claim:loophome:windows-mail-linked-hint-path-is-neither-followed-nor-fatal´
    /// ´test:unit:windows-mail-untrusted-hint-path-stays-advisory´
    #[test]
    fn windows_mail_untrusted_hint_path_stays_advisory() {
        let fixture = Fixture::new("untrusted");
        let target = fixture.directory("target");
        let link = fixture.0.join("workers");
        junction(&link, &target);
        let mut notifications = Notifications::new();
        assert!(!advanced(&mut notifications, &link, true));
        assert!(notifications.configurations.is_empty(), "link not followed");
        assert!(
            io::absolute(&link, true).is_err(),
            "the actual read still refuses the link"
        );
        assert!(advanced(&mut notifications, &target, true));
    }

    /// ´claim:loophome:windows-mail-resource-exhaustion-excludes-single-path-failures´
    /// ´test:unit:windows-mail-names-exhausted-resources´
    #[test]
    fn windows_mail_names_exhausted_resources() {
        let error = |code| MailError::Io(std::io::Error::from_raw_os_error(code));
        assert!(
            EXHAUSTED
                .into_iter()
                .all(|code| resource_exhausted(&error(code)))
        );
        // Absence, refused access and a sharing conflict concern one path only.
        assert!(
            [2, 5, 32]
                .into_iter()
                .all(|code| !resource_exhausted(&error(code)))
        );
        assert!(!resource_exhausted(&MailError::Capacity));
    }

    /// The missing watch is this host's normal mode, so a pass logs no failure.
    /// ´claim:loophome:windows-mail-pass-logs-no-missing-watch´
    /// ´test:unit:windows-mail-pass-logs-no-missing-watch´
    #[test]
    fn windows_mail_pass_logs_no_missing_watch() {
        let fixture = Fixture::new("log");
        let outbox = fixture.directory("outbox");
        let log = fixture.0.join("log");
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(File::create(&log).expect("capture"))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("capture works");
            let held = io::absolute(&outbox, true).expect("held outbox");
            let mut notifications = Notifications::new();
            notifications.begin_scan();
            notifications.path(&outbox, true).expect("path");
            notifications.add(&outbox, &held, None).expect("mailbox");
            notifications.finish_scan();
            let _changes = notifications.wait(Duration::ZERO).expect("timer");
        });
        let text = fs::read_to_string(&log).expect("diagnostics");
        assert!(text.contains("capture works"), "{text}");
        assert_eq!(text.lines().count(), 1, "{text}");
    }
}
