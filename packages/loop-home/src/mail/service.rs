//! Serialized scan, admission and recovery through the journal/publication interface.
#[cfg(all(test, unix))]
use super::Address;
#[cfg(all(test, unix))]
use super::directory::Inventory;
#[cfg(windows)]
use super::directory::verify_outbox;
use super::journal::Directory as Held;
use super::journal::{
    Journal, MAX_LETTER_BYTES, MailError, PRUNE_INTERVAL_SECONDS, Phase, Pins, Record, Result,
    Witness, digest,
};
#[cfg(windows)]
use super::publication::PublicationEndpoint as _;
use super::{
    AddressDomain,
    directory::{Actor, Directory, KeyedInventory},
    instant::Instant,
    io, publication, refusal, retry,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::{Duration, Instant as Monotonic};

#[cfg(test)]
thread_local! {
    static REFUSAL_HISTORY_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

trait Clock {
    fn now(&mut self) -> Result<Instant>;
    fn wait(&mut self);
    fn monotonic(&self) -> Monotonic {
        Monotonic::now()
    }
}
struct HostClock;
impl Clock for HostClock {
    fn now(&mut self) -> Result<Instant> {
        Instant::now()
    }
    fn wait(&mut self) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) enum Wake {
    Scan,
    Senders(BTreeSet<String>),
    Maintenance,
    Retry,
}

/// Source changes that a restoring rename does not alter (ctime deliberately excluded).
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceObservation {
    device: u64,
    inode: u64,
    size: u64,
    links: u64,
    owner: u32,
    group: u32,
    mode: u32,
    modified: i64,
    modified_ns: i64,
}

/// Source changes that a restoring rename does not alter: identity, length, number of
/// names, last write time, owner and access rule.
#[cfg(windows)]
#[derive(Clone, Debug, Eq, PartialEq)]
enum SourceObservation {
    Seen(io::Observed),
    /// A listed entry that the host's look refuses, such as a link, with the reason.
    Unopened(String),
}

/// Look at one submitted name without following a link.
#[cfg(unix)]
fn source_observation(outbox: &Held, name: &OsStr) -> Result<SourceObservation> {
    let info = nix::sys::stat::fstatat(outbox, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)?;
    Ok(SourceObservation {
        device: info.st_dev,
        inode: info.st_ino,
        size: u64::try_from(info.st_size)
            .map_err(|_| MailError::Invalid("invalid-file: negative source size"))?,
        links: info.st_nlink,
        owner: info.st_uid,
        group: info.st_gid,
        mode: info.st_mode,
        modified: info.st_mtime,
        modified_ns: info.st_mtime_nsec,
    })
}

/// Look at one submitted name without following a link.
#[cfg(windows)]
fn source_observation(outbox: &Held, name: &OsStr) -> Result<SourceObservation> {
    match io::observe(outbox, Path::new(name)) {
        Ok(Some(observed)) => Ok(SourceObservation::Seen(observed)),
        Err(error) if !confined(&error) => Err(error),
        Err(error) if listed(outbox, name)? => Ok(SourceObservation::Unopened(error.to_string())),
        Ok(None) | Err(_) => Err(MailError::Io(std::io::ErrorKind::NotFound.into())),
    }
}

/// Whether a failure to open an entry stays with that entry. Every open failure counts
/// for the whole pass here, because a participant cannot keep the service from a look.
#[cfg(unix)]
const fn confined(_error: &MailError) -> bool {
    false
}

/// Whether a failure to open an entry stays with that entry. On this host a participant
/// causes one by a link, a pending deletion, a handle without sharing or an access rule
/// that leaves the service out, and must not stop the mail of the others by it.
#[cfg(windows)]
fn confined(error: &MailError) -> bool {
    use std::io::ErrorKind::{PermissionDenied, ResourceBusy};
    match error {
        MailError::Entry(_) => true,
        MailError::Io(error) => matches!(error.kind(), PermissionDenied | ResourceBusy),
        _ => false,
    }
}

/// Whether the name is taken, by a link too.
#[cfg(unix)]
fn present(directory: &Held, name: &OsStr) -> Result<bool> {
    match nix::sys::stat::fstatat(directory, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(nix::errno::Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Whether the name is taken, by a link too.
#[cfg(windows)]
fn present(directory: &Held, name: &OsStr) -> Result<bool> {
    match io::observe(directory, Path::new(name)) {
        Ok(found) => Ok(found.is_some()),
        Err(error) if confined(&error) => listed(directory, name),
        Err(error) => Err(error),
    }
}

/// Whether the listing shows the exact name. It also shows entries that a look refuses:
/// a link, a name that the platform layer does not open, an entry whose deletion is
/// pending and one whose access rule leaves the service out.
#[cfg(windows)]
fn listed(directory: &Held, name: &OsStr) -> Result<bool> {
    Ok(io::names(directory)?.iter().any(|entry| entry == name))
}

pub(super) struct Service {
    pub directory: Directory,
    pub journal: Journal,
    last_prune: Option<Monotonic>,
    clock: Box<dyn Clock>,
    last_scan: Option<Monotonic>,
    last_full_scan: Option<Monotonic>,
    last_maintenance: Option<Monotonic>,
    retries: retry::Queue,
    refused: BTreeMap<retry::Key, SourceObservation>,
    configuration: u64,
    activity: super::activity::Activity,
    #[cfg(test)]
    attempts: usize,
}
impl Service {
    pub fn new(directory: Directory, journal: Journal) -> Self {
        Self {
            directory,
            journal,
            last_prune: None,
            clock: Box::new(HostClock),
            last_scan: None,
            last_full_scan: None,
            last_maintenance: None,
            retries: retry::Queue::default(),
            refused: BTreeMap::new(),
            configuration: 0,
            activity: super::activity::Activity::default(),
            #[cfg(test)]
            attempts: 0,
        }
    }
    fn pins(inventory: &KeyedInventory, records: &[Record]) -> Result<Pins> {
        let mut pins = Pins::default();
        // Probe only journalled names. Unrelated inbox history cannot affect retention.
        for record in records {
            let recipient = &record.recipient;
            if let Some(actor) = inventory.actors.get(recipient) {
                if actor.active && present(&actor.inbox, OsStr::new(&record.inbox_name))? {
                    pins.active_inboxes.insert(record.delivery.clone());
                }
            } else if record.phase == Phase::Complete
                && inventory.could_have_active_inbox(recipient)
            {
                // Unavailability does not establish that an active inbox is empty.
                pins.active_inboxes.insert(record.delivery.clone());
            }
        }
        Ok(pins)
    }
    fn prune(&mut self, inventory: &KeyedInventory) -> Result<()> {
        self.journal
            .prune_projected(&Instant::now()?, |records| Self::pins(inventory, records))?;
        self.last_prune = Some(self.clock.monotonic());
        Ok(())
    }
    fn prune_due(&self) -> bool {
        self.last_prune.is_none_or(|last| {
            self.clock.monotonic().saturating_duration_since(last)
                >= Duration::from_secs(PRUNE_INTERVAL_SECONDS)
        })
    }
    fn maintenance_due(&self) -> bool {
        self.last_maintenance.is_none_or(|last| {
            self.clock.monotonic().saturating_duration_since(last)
                >= Duration::from_secs(PRUNE_INTERVAL_SECONDS)
        })
    }
    fn maintenance_wait(&self, notifications: &super::notify::Notifications) -> Duration {
        let retention = self.last_prune.map_or(Duration::ZERO, |last| {
            Duration::from_secs(PRUNE_INTERVAL_SECONDS)
                .saturating_sub(self.clock.monotonic().saturating_duration_since(last))
        });
        let retention = retention.min(self.last_maintenance.map_or(Duration::ZERO, |last| {
            Duration::from_secs(PRUNE_INTERVAL_SECONDS)
                .saturating_sub(self.clock.monotonic().saturating_duration_since(last))
        }));
        if notifications.degraded() {
            retention.min(self.last_full_scan.map_or(Duration::ZERO, |last| {
                FALLBACK_INTERVAL.saturating_sub(last.elapsed())
            }))
        } else {
            retention
        }
    }
    pub fn wait_for_change(
        &mut self,
        notifications: &mut super::notify::Notifications,
    ) -> Result<Wake> {
        loop {
            self.publish_activity();
            let maintenance = self.maintenance_wait(notifications);
            let maintenance = self
                .activity
                .wait(self.clock.monotonic())
                .map_or(maintenance, |wait| wait.min(maintenance));
            let wait = self
                .retries
                .wait(self.clock.monotonic())
                .map_or(maintenance, |retry| retry.min(maintenance));
            let changes = notifications.wait(wait)?;
            // Decode the complete batch before filtering: configuration can follow an outbox event.
            self.configuration_changed(notifications);
            let mut scan = false;
            let mut selected = BTreeSet::new();
            let mut retry = false;
            for change in changes {
                match change {
                    super::notify::Change::Reconcile => scan = true,
                    super::notify::Change::Timer => {
                        retry |= self
                            .retries
                            .wait(self.clock.monotonic())
                            .is_some_and(|wait| wait.is_zero());
                    }
                    super::notify::Change::ReadClose(_, _, _) => {}
                    super::notify::Change::Outbox(path, sender, name) => {
                        if !self.source_ready(&sender, &name, self.clock.monotonic()) {
                            continue;
                        }
                        let recognized = io::absolute_directory(&path).and_then(|outbox| {
                            refusal::recognized_in(
                                super::directory::refusal_read_custody(&sender),
                                &self.journal,
                                &outbox,
                                &sender,
                                &name,
                            )
                        });
                        if !matches!(recognized, Ok(true)) {
                            let present = self.source_identity(&sender, &name);
                            if !matches!(&present, Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound)
                            {
                                selected.insert(sender);
                            }
                        }
                    }
                }
            }
            scan |= notifications.degraded()
                && self
                    .last_full_scan
                    .is_none_or(|last| last.elapsed() >= FALLBACK_INTERVAL);
            retry |= self
                .retries
                .wait(self.clock.monotonic())
                .is_some_and(|wait| wait.is_zero());
            if scan {
                return Ok(Wake::Scan);
            }
            if !selected.is_empty() {
                return Ok(Wake::Senders(selected));
            }
            if self.prune_due() || self.maintenance_due() {
                return Ok(Wake::Maintenance);
            }
            if retry {
                return Ok(Wake::Retry);
            }
        }
    }
    pub fn publish_activity(&mut self) {
        self.activity.publish(&self.journal, self.clock.monotonic());
    }
    fn configuration_changed(&mut self, notifications: &super::notify::Notifications) {
        if self.configuration != notifications.configuration() {
            self.refused.clear();
            self.configuration = notifications.configuration();
        }
    }
    fn source_identity(&self, sender: &str, name: &OsStr) -> Result<SourceObservation> {
        let path = self.directory.mailbox_for_key(sender)?.join("outbox");
        source_observation(&io::absolute_directory(&path)?, name)
    }
    fn source_ready(&mut self, sender: &str, name: &OsStr, now: Monotonic) -> bool {
        let key = (sender.to_owned(), name.to_owned());
        let Some(prior) = self.refused.get(&key) else {
            return true;
        };
        let current = self.source_identity(sender, name);
        let changed = current.as_ref().ok() != Some(prior);
        if matches!(&current, Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound)
        {
            self.refused.remove(&key);
            self.retry_later(sender, name, retry::Work::Source);
        }
        self.retries.ready(&key, now) || changed
    }
    fn retry_later(&mut self, sender: &str, name: &OsStr, work: retry::Work) {
        self.retries.schedule(
            (sender.to_owned(), name.to_owned()),
            work,
            self.clock.monotonic(),
        );
    }
    /// The retry clock enumerates only due keys, never sender outboxes or a discovery scan.
    pub fn retry_due(&mut self) -> Vec<String> {
        self.retry_due_at(self.clock.monotonic())
    }
    fn retry_due_at(&mut self, now: Monotonic) -> Vec<String> {
        let mut failures = Vec::new();
        let mut entries = self
            .retries
            .due(now)
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        for key in retry_order(self.journal.address_domain(), entries.keys().cloned()) {
            let Some(entry) = entries.remove(&key) else {
                continue;
            };
            self.activity.counters.due_retries += 1;
            let unwritten = self.activity.counters.refusals_unwritten;
            let written = self.activity.counters.refusals_written;
            let result = self.retry_letter(&key.0, &key.1, &entry.work);
            if let Err(error) = &result
                && self.activity.counters.refusals_unwritten == unwritten
                && self.activity.counters.refusals_written == written
            {
                self.activity
                    .unwritten(self.clock.monotonic(), &key.0, &key.1, error);
            }
            tracing::debug!(sender = %key.0, letter = %key.1.to_string_lossy(), success = result.is_ok(), "mail retry complete");
            if let Err(error) = result {
                failures.push(format!("{}: {error}", key.0));
                if !matches!(&entry.work, retry::Work::Source | retry::Work::Reconsider)
                    || timed_retry(&error)
                {
                    self.retries.failed(key, entry, self.clock.monotonic());
                } else {
                    self.retries.remove_source(&key);
                    self.retries.reconsider(key, self.clock.monotonic());
                }
            } else {
                self.retries.remove(&key);
                self.refused.remove(&key);
            }
        }
        failures
    }
    fn retry_letter(&mut self, sender: &String, name: &OsStr, work: &retry::Work) -> Result<()> {
        match work {
            retry::Work::Accepted(delivery) => {
                let record = self.journal.record(delivery)?;
                if record.completed.is_none() {
                    let inventory = self.directory.inventory_keys()?;
                    let recipient = record.recipient.clone();
                    publication::reconcile_retry_preparation(
                        &self.journal,
                        &actor(&inventory, sender)?.endpoint,
                        &actor(&inventory, &recipient)?.endpoint,
                        &record.outgoing,
                    )?;
                    self.finish(&inventory, &record)?;
                }
                Ok(())
            }
            retry::Work::Restoration(recipient) => {
                let accepted = self.journal.records()?.into_iter().find(|record| {
                    record.sender == sender.as_str()
                        && Some(record.outgoing.as_str()) == name.to_str()
                        && record.completed.is_none()
                });
                if let Some(record) = accepted {
                    let work = retry::Work::Accepted(record.delivery);
                    self.retry_later(sender, name, work.clone());
                    return self.retry_letter(sender, name, &work);
                }
                let inventory = self.directory.inventory_keys()?;
                let text = name
                    .to_str()
                    .ok_or(MailError::Invalid("restoration name encoding"))?;
                self.reconcile(&inventory, sender, recipient, text)?;
                self.retry_source(sender, name)
            }
            retry::Work::Source | retry::Work::Reconsider => self.retry_source(sender, name),
        }
    }
    fn retry_source(&mut self, sender: &String, name: &OsStr) -> Result<()> {
        // The due queue authorizes this attempt even though it has removed the deadline.
        self.refused.remove(&(sender.clone(), name.to_owned()));
        // Presence is only a hint; candidate performs every fresh admission check itself.
        let path = self.directory.mailbox_for_key(sender)?.join("outbox");
        if present(&io::absolute_directory(&path)?, name)? {
            return self.candidate(sender, name);
        }
        let inventory = self.directory.inventory_keys()?;
        let source = actor(&inventory, sender)?;
        if present(&source.outbox, name)? {
            return self.candidate(sender, name);
        }
        refusal::clear_in(
            &source.endpoint,
            &self.journal,
            &source.outbox,
            &source.staging,
            sender,
            name,
        )
    }
    pub fn scan_watching(
        &mut self,
        notifications: &mut super::notify::Notifications,
    ) -> Result<Vec<String>> {
        self.start_scan();
        self.last_full_scan = self.last_scan;
        // Fallback and invalidation scans must not postpone hourly reconsideration.
        if self.maintenance_due() {
            self.journal.remeasure()?;
            self.last_maintenance = Some(self.clock.monotonic());
        }
        notifications.begin_scan();
        self.directory.watch_roots(notifications)?;
        let mut inventory = self.directory.inventory_keys()?;
        // Only configuration needs a second identity check after inventory. Roots were armed first.
        self.directory.watch_configuration(notifications)?;
        self.watch_inventory(notifications, &mut inventory, None);
        notifications.finish_scan();
        self.configuration_changed(notifications);
        // Arming precedes candidate enumeration, including the first scan after restart.
        let count = inventory.actors.len();
        let result = self.scan_inventory(&inventory);
        drop(inventory);
        tracing::debug!(mailboxes = count, "mail scan complete");
        result
    }
    fn start_scan(&mut self) {
        let now = Monotonic::now();
        std::thread::sleep(scan_delay(self.last_scan, now));
        self.last_scan = Some(Monotonic::now());
        self.activity.counters.scans_started += 1;
        tracing::debug!("mail scan started");
    }
    fn watch_inventory(
        &self,
        notifications: &mut super::notify::Notifications,
        inventory: &mut KeyedInventory,
        selected: Option<&BTreeSet<String>>,
    ) {
        let mut failures = Vec::new();
        inventory.actors.retain(|address, actor| {
            if selected.is_some_and(|selected| !selected.contains(address)) { return true; }
            let registered = (|| -> Result<()> {
                let mailbox = self.directory.mailbox_for_key(address)?;
                notifications.path(&mailbox, true)?;
                notifications.add(&mailbox.join("outbox"), &actor.outbox, Some(address.clone()))?;
                notifications.add(&mailbox.join("inbox"), &actor.inbox, None)?;
                notifications.current(&mailbox.join("outbox"), &actor.outbox, true)?;
                notifications.current(&mailbox.join("inbox"), &actor.inbox, true)
            })();
            if let Err(error) = registered {
                tracing::warn!(%address, reason = %error, "mailbox watch registration failed; mailbox skipped");
                failures.push(format!("{address}: notification registration: {error}"));
                false
            } else { true }
        });
        inventory.failures.extend(failures);
    }
    /// Resolve only selected senders; admission retains its separate global accounting census.
    pub fn scan_selected(
        &mut self,
        notifications: &mut super::notify::Notifications,
        mut selected: BTreeSet<String>,
    ) -> Result<Vec<String>> {
        self.start_scan();
        selected.extend(self.retries.due_senders(self.clock.monotonic()));
        let maintenance_failures = if self.maintenance_due() || self.prune_due() {
            let accounting = self.directory.inventory_keys()?;
            if self.maintenance_due() {
                self.maintain_inventory(notifications, &accounting)?;
            } else {
                self.prune(&accounting)?;
            }
            accounting.failures
        } else {
            Vec::new()
        };
        let mut inventory = self.directory.resolve_keys(&selected)?;
        self.watch_inventory(notifications, &mut inventory, Some(&selected));
        self.configuration_changed(notifications);
        let mut failures = inventory.failures.clone();
        failures.extend(maintenance_failures);
        let queues = self.candidates(&inventory, Some(&selected), &mut failures)?;
        for (sender, name) in schedule(queues) {
            if let Err(error) = self.candidate(&sender, &name) {
                failures.push(format!("{sender}: {error}"));
            }
        }
        // A steady stream of new sources must not starve already claimed work.
        failures.extend(self.retry_due());
        tracing::debug!(mailboxes = selected.len(), "mail selected scan complete");
        Ok(failures)
    }
    /// The specification's retention interval does not enumerate outbox candidates.
    pub fn maintain(
        &mut self,
        notifications: &mut super::notify::Notifications,
    ) -> Result<Vec<String>> {
        let inventory = self.directory.inventory_keys()?;
        self.maintain_inventory(notifications, &inventory)?;
        let mut failures = inventory.failures.clone();
        failures.extend(self.retry_due());
        Ok(failures)
    }
    fn maintain_inventory(
        &mut self,
        notifications: &mut super::notify::Notifications,
        inventory: &KeyedInventory,
    ) -> Result<()> {
        self.journal.remeasure()?;
        self.directory.watch_configuration(notifications)?;
        if notifications.configuration() != self.configuration {
            notifications.reconcile();
        }
        for (address, actor) in &inventory.actors {
            let mailbox = self.directory.mailbox_for_key(address)?;
            if !notifications.covers(&mailbox.join("outbox"), &actor.outbox)?
                || !notifications.covers(&mailbox.join("inbox"), &actor.inbox)?
            {
                notifications.invalidate_configuration();
                notifications.reconcile();
            }
        }
        self.prune(inventory)?;
        self.last_maintenance = Some(self.clock.monotonic());
        Ok(())
    }
    fn tick(&mut self) -> Result<Instant> {
        let mut waiting = None;
        loop {
            let now = self.clock.now()?;
            match self.journal.check_clock(&now) {
                Ok(()) => {
                    if waiting.is_some() {
                        tracing::info!(now = %now, reserved = ?self.journal.greatest_reserved(), "clock wait left");
                    }
                    return Ok(now);
                }
                Err(MailError::ClockWait) => {
                    if waiting.is_none() {
                        waiting = Some(tracing::info_span!("mail.clock_wait", reserved = ?self.journal.greatest_reserved()).entered());
                        tracing::info!(reserved = ?self.journal.greatest_reserved(), "clock wait entered");
                        writeln!(
                            std::io::stderr().lock(),
                            "mail condition: {}",
                            MailError::ClockWait
                        )?;
                    }
                    if self.last_prune.is_some() && self.prune_due() {
                        let inventory = self.directory.inventory_keys()?;
                        self.prune(&inventory)?;
                    }
                    tracing::trace!(now = %now, "clock wait tick");
                    self.clock.wait();
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn recover(&mut self, inventory: &KeyedInventory) -> Result<Vec<String>> {
        let mut failures = Vec::new();
        for (sender, recipient, name) in publication::pending_restoration_keys(&self.journal)? {
            let _span = tracing::info_span!("mail.recover_restoration", %sender, %recipient, letter = %name).entered();
            if let Err(error) = self.reconcile(inventory, &sender, &recipient, &name) {
                self.retry_later(
                    &sender,
                    OsStr::new(&name),
                    retry::Work::Restoration(recipient.clone()),
                );
                tracing::warn!(reason = %error, "recovery failed");
                failures.push(error.to_string());
            }
        }
        for (sender, recipient, name) in publication::pending_preparation_keys(&self.journal)? {
            let _span = tracing::info_span!("mail.recover_preparation", %sender, %recipient, letter = %name).entered();
            let accepted = self.journal.records()?.into_iter().find(|record| {
                record.sender == sender.as_str()
                    && record.outgoing == name
                    && record.completed.is_none()
            });
            let result = (|| -> Result<()> {
                if accepted.is_some() {
                    publication::reconcile_accepted_preparation(
                        &self.journal,
                        &actor(inventory, &sender)?.endpoint,
                        &actor(inventory, &recipient)?.endpoint,
                        &name,
                    )
                    .map(|_| ())
                } else {
                    self.reconcile(inventory, &sender, &recipient, &name)
                }
            })();
            if let Err(error) = result {
                let work = accepted.map_or_else(
                    || retry::Work::Restoration(recipient.clone()),
                    |record| retry::Work::Accepted(record.delivery),
                );
                self.retry_later(&sender, OsStr::new(&name), work);
                tracing::warn!(reason = %error, "recovery failed");
                failures.push(error.to_string());
            }
        }
        failures.extend(self.recover_accepted(inventory)?);
        let pending = self
            .journal
            .records()?
            .into_iter()
            .filter(|record| record.completed.is_none())
            .map(|record| (record.sender, record.outgoing))
            .collect::<BTreeSet<_>>();
        for (sender, actor) in &inventory.actors {
            if let Err(error) = refusal::maintain_pending_in(
                &actor.endpoint,
                &self.journal,
                &actor.outbox,
                &actor.staging,
                sender,
                &pending,
            ) {
                tracing::warn!(%sender, reason = %error, "refusal maintenance failed");
                failures.push(error.to_string());
            }
            for name in io::names(&actor.staging)? {
                if let Some(name) = name.to_str()
                    && let Ok(outgoing) = self.journal.address_domain().submission(name)
                    && !pending.contains(&(sender.clone(), name.to_owned()))
                    && let Err(error) = self.reconcile(inventory, sender, &outgoing.recipient, name)
                {
                    self.retry_later(
                        sender,
                        OsStr::new(name),
                        retry::Work::Restoration(outgoing.recipient.clone()),
                    );
                    tracing::warn!(%sender, recipient = %outgoing.recipient, letter = %name, reason = %error, "recovery failed");
                    failures.push(error.to_string());
                }
            }
        }
        Ok(failures)
    }
    fn recover_accepted(&mut self, inventory: &KeyedInventory) -> Result<Vec<String>> {
        let mut failures = Vec::new();
        for record in self
            .journal
            .records()?
            .into_iter()
            .filter(|record| record.completed.is_none())
        {
            let _span = tracing::info_span!("mail.recover_publication", sender = %record.sender, recipient = %record.recipient, letter = %record.outgoing, delivery = %record.delivery).entered();
            tracing::info!("recovering pending publication");
            if let Err(error) = self.finish(inventory, &record) {
                tracing::warn!(reason = %error, "publication remains pending");
                self.journal.pending(&record.delivery, &error.to_string())?;
                let sender = record.sender.clone();
                self.retry_later(
                    &sender,
                    OsStr::new(&record.outgoing),
                    retry::Work::Accepted(record.delivery.clone()),
                );
                if let Err(projection) = (|| -> Result<()> {
                    self.project(
                        actor(inventory, &sender)?,
                        &sender,
                        OsStr::new(&record.outgoing),
                        Some((record.bytes, record.digest.clone())),
                        ("pending-delivery", &error.to_string()),
                        Some(record.delivery.clone()),
                    )
                })() {
                    failures.push(projection.to_string());
                }
                failures.push(error.to_string());
            }
        }
        Ok(failures)
    }
    fn reconcile(
        &mut self,
        inventory: &KeyedInventory,
        sender: &String,
        recipient: &String,
        name: &str,
    ) -> Result<()> {
        let _span =
            tracing::info_span!("mail.reconcile", %sender, %recipient, letter = %name).entered();
        let sender = actor(inventory, sender)?;
        let recipient = actor(inventory, recipient)?;
        publication::reconcile_unpublished(
            &mut self.journal,
            &sender.endpoint,
            &recipient.endpoint,
            name,
        )
    }
    fn finish(&mut self, inventory: &KeyedInventory, record: &Record) -> Result<()> {
        let _span = tracing::info_span!("mail.finish", sender = %record.sender, recipient = %record.recipient, letter = %record.outgoing, delivery = %record.delivery).entered();
        let sender_address = record.sender.clone();
        let recipient_address = record.recipient.clone();
        let sender = actor(inventory, &sender_address)?;
        let recipient = actor(inventory, &recipient_address)?;
        if record.phase == Phase::Discarded {
            publication::discard(
                &mut self.journal,
                &sender.endpoint,
                &recipient.endpoint,
                &record.delivery,
            )?;
            self.project(
                sender,
                &sender_address,
                OsStr::new(&record.outgoing),
                Some((record.bytes, record.digest.clone())),
                (
                    "io-failure",
                    record
                        .discard_disposition
                        .as_deref()
                        .unwrap_or("discarded transport"),
                ),
                None,
            )?;
            self.journal
                .finish_discard(&record.delivery, Instant::now()?)?;
        } else {
            publication::publish(
                &mut self.journal,
                &sender.endpoint,
                &recipient.endpoint,
                &record.delivery,
            )?;
            let current = self.journal.record(&record.delivery)?;
            publication::cleanup_source_in(
                self.journal.address_domain(),
                &sender.endpoint,
                &recipient.endpoint,
                &current,
            )?;
            refusal::clear_in(
                &sender.endpoint,
                &self.journal,
                &sender.outbox,
                &sender.staging,
                &record.sender,
                OsStr::new(&record.outgoing),
            )?;
            self.journal.advance(
                &record.delivery,
                Phase::Complete,
                &Witness::Absent,
                Instant::now()?,
            )?;
            self.activity.counters.deliveries += 1;
            tracing::info!(delivered = 1, "letter delivered");
        }
        self.retries
            .remove(&(sender_address, OsString::from(&record.outgoing)));
        Ok(())
    }
    fn project(
        &mut self,
        actor: &Actor,
        sender: &String,
        name: &OsStr,
        observation: Option<(u64, String)>,
        diagnostic: (&str, &str),
        delivery: Option<Instant>,
    ) -> Result<()> {
        let recipient = name
            .to_str()
            .and_then(|name| self.journal.address_domain().submission(name).ok())
            .map(|outgoing| outgoing.recipient);
        let _span = tracing::info_span!("mail.refusal", %sender, recipient = recipient.as_deref(), letter = %name.to_string_lossy(), code = diagnostic.0).entered();
        refusal::project(
            &self.journal,
            &actor.outbox,
            &actor.staging,
            refusal::Projection {
                sender,
                name,
                custody: &actor.endpoint,
                observation,
                code: diagnostic.0,
                reason: diagnostic.1,
                now: Instant::now()?,
                delivery,
                staging_bytes: publication::staging_bytes(
                    &self
                        .directory
                        .inventory_keys()?
                        .actors
                        .values()
                        .map(|actor| &actor.endpoint)
                        .collect::<Vec<_>>(),
                )?,
            },
        )?;
        self.activity.counters.refusals_written += 1;
        if diagnostic.0 == "pending-delivery" {
            tracing::warn!(
                pending = 1,
                code = diagnostic.0,
                reason = diagnostic.1,
                "letter pending"
            );
        } else {
            tracing::warn!(
                refused = 1,
                code = diagnostic.0,
                reason = diagnostic.1,
                "letter refused"
            );
        }
        Ok(())
    }
    /// List the submissions of each sender. An entry whose receipt check fails for itself
    /// alone is left out of this pass and reported.
    fn candidates(
        &self,
        inventory: &KeyedInventory,
        selected: Option<&BTreeSet<String>>,
        failures: &mut Vec<String>,
    ) -> Result<BTreeMap<String, VecDeque<OsString>>> {
        let mut queues = BTreeMap::new();
        for (sender, actor) in &inventory.actors {
            if !actor.active || selected.is_some_and(|selected| !selected.contains(sender)) {
                continue;
            }
            let mut names = Vec::new();
            for name in io::names(&actor.outbox)? {
                match refusal::recognized_in(
                    &actor.endpoint,
                    &self.journal,
                    &actor.outbox,
                    sender,
                    &name,
                ) {
                    Ok(true) => {}
                    Ok(false) => names.push(name),
                    Err(error) if confined(&error) => failures.push(format!("{sender}: {error}")),
                    Err(error) => return Err(error),
                }
            }
            names.sort_by_cached_key(|name| sort_key(self.journal.address_domain(), name));
            queues.insert(sender.clone(), names.into());
        }
        Ok(queues)
    }
    /// One finite round-robin scan; arrivals during it wait for the next call.
    pub fn scan(&mut self) -> Result<Vec<String>> {
        self.activity.counters.scans_started += 1;
        let _span = tracing::trace_span!("mail.scan").entered();
        let inventory = self.directory.inventory_keys()?;
        self.scan_inventory(&inventory)
    }
    fn forget_absent_refusals(&mut self, inventory: &KeyedInventory) {
        let absent = self
            .refused
            .keys()
            .filter(|(sender, name)| {
                inventory.actors.get(sender).is_some_and(|actor| {
                    !actor.active || matches!(present(&actor.outbox, name), Ok(false))
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in absent {
            self.refused.remove(&key);
            self.retries.remove_source(&key);
        }
    }
    fn scan_inventory(&mut self, inventory: &KeyedInventory) -> Result<Vec<String>> {
        let mut failures = inventory.failures.clone();
        failures.extend(self.recover(inventory)?);
        self.forget_absent_refusals(inventory);
        if self.prune_due() {
            self.prune(inventory)?;
        }
        let queues = self.candidates(inventory, None, &mut failures)?;
        for (sender, name) in schedule(queues) {
            if let Err(error) = self.candidate(&sender, &name) {
                failures.push(format!("{sender}: {error}"));
            }
        }
        failures.extend(self.retry_due());
        Ok(failures)
    }
    fn candidate(&mut self, sender_address: &String, name: &OsStr) -> Result<()> {
        if !self.source_ready(sender_address, name, self.clock.monotonic()) {
            return Ok(());
        }
        let key = (sender_address.clone(), name.to_owned());
        let due = self.retries.take_source_due(&key, self.clock.monotonic());
        // Observe before attempting; an actor replacement during refusal is not the refused inode.
        let identity = self.source_identity(sender_address, name).ok();
        #[cfg(test)]
        {
            self.attempts += 1;
        }
        tracing::debug!(sender = %sender_address, letter = %name.to_string_lossy(), "mail candidate attempt");
        self.activity.counters.candidate_attempts += 1;
        let written = self.activity.counters.refusals_written;
        let result = self.try_candidate(sender_address, name);
        if let Err(error) = &result
            && self.activity.counters.refusals_written == written
        {
            self.activity
                .unwritten(self.clock.monotonic(), sender_address, name, error);
        }
        if result.is_err() {
            if let Some(identity) = identity {
                self.refused.insert(key.clone(), identity);
            }
            if result.as_ref().is_err_and(timed_retry) {
                if let Some(entry) = due {
                    self.retries
                        .failed(key.clone(), entry, self.clock.monotonic());
                } else {
                    self.retry_later(sender_address, name, retry::Work::Source);
                }
            } else {
                self.retries.remove_source(&key);
                self.retries.reconsider(key.clone(), self.clock.monotonic());
            }
        } else {
            self.refused.remove(&key);
            self.retries.remove(&key);
        }
        result
    }
    fn try_candidate(&mut self, sender_address: &String, name: &OsStr) -> Result<()> {
        let recipient = name
            .to_str()
            .and_then(|name| self.journal.address_domain().submission(name).ok())
            .map(|outgoing| outgoing.recipient);
        let _span = tracing::info_span!("mail.delivery", sender = %sender_address, recipient = recipient.as_deref(), letter = %name.to_string_lossy()).entered();
        let mut targets = BTreeSet::from([sender_address.clone()]);
        if let Some(recipient) = &recipient {
            targets.insert(recipient.clone());
        }
        // The current staging/retention contract still requires the global census.
        // It also retains cross-mailbox UID collision admission, before any source read.
        let (inventory, accounting) = self.directory.resolve_for_admission_keys(&targets)?;
        let sender = admitted_actor(&inventory, &accounting, sender_address)?;
        let observation = observe(sender, name).ok();
        match self.deliver(&inventory, &accounting, sender_address, name) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.refuse_candidate(&inventory, sender_address, name, observation, error)
            }
        }
    }
    fn refuse_candidate(
        &mut self,
        inventory: &KeyedInventory,
        sender_address: &String,
        name: &OsStr,
        observation: Option<(u64, String)>,
        error: MailError,
    ) -> Result<()> {
        let sender = actor(inventory, sender_address)?;
        // Another process still holds the letter: it stays in the outbox without a receipt
        // until a later pass. Any other held object is an ordinary failure.
        #[cfg(windows)]
        if is_letter_in_use(&error) {
            return Err(error);
        }
        #[cfg(test)]
        if REFUSAL_HISTORY_FAILURE.with(|failure| failure.replace(false)) {
            return Err(std::io::Error::other("fixture refusal history unavailable").into());
        }
        let accepted = self.journal.records()?.into_iter().find(|record| {
            record.sender == sender_address.as_str()
                && Some(record.outgoing.as_str()) == name.to_str()
                && record.completed.is_none()
        });
        if let Some(record) = accepted {
            self.retry_later(
                sender_address,
                name,
                retry::Work::Accepted(record.delivery.clone()),
            );
            self.journal.pending(&record.delivery, &error.to_string())?;
            self.project(
                sender,
                sender_address,
                name,
                Some((record.bytes, record.digest)),
                ("pending-delivery", &error.to_string()),
                Some(record.delivery),
            )?;
        } else {
            if let Some(text) = name.to_str()
                && let Ok(outgoing) = self.journal.address_domain().submission(text)
                && inventory.actors.contains_key(&outgoing.recipient)
                && matches!(present(&sender.staging, name), Ok(true))
            {
                if let Err(error) =
                    self.reconcile(inventory, sender_address, &outgoing.recipient, text)
                {
                    self.retry_later(
                        sender_address,
                        name,
                        retry::Work::Restoration(outgoing.recipient),
                    );
                    return Err(error);
                }
                self.retries
                    .remove_restoration(&(sender_address.clone(), name.to_owned()));
            }
            self.project(
                sender,
                sender_address,
                name,
                observation,
                (refusal::code(&error), &error.to_string()),
                None,
            )?;
        }
        Err(error)
    }
    fn admit_capacity(&mut self, accounting: &KeyedInventory) -> Result<()> {
        let pruned = self.prune_due();
        if pruned {
            self.prune(accounting)?;
        }
        let staging = publication::staging_bytes(
            &accounting
                .actors
                .values()
                .map(|actor| &actor.endpoint)
                .collect::<Vec<_>>(),
        )?;
        match self.journal.capacity(staging) {
            Err(MailError::Capacity) if !pruned => {
                self.prune(accounting)?;
                self.journal.capacity(staging)
            }
            result => result,
        }
    }
    fn deliver(
        &mut self,
        inventory: &KeyedInventory,
        accounting: &KeyedInventory,
        sender_address: &String,
        name: &OsStr,
    ) -> Result<()> {
        let text = name.to_str().ok_or(MailError::Invalid(
            "invalid-name: outgoing filename is not UTF-8",
        ))?;
        let outgoing = self
            .journal
            .address_domain()
            .submission(text)
            .map_err(|_| MailError::Invalid("invalid-name: outgoing filename"))?;
        let decision = self
            .directory
            .decision_key(sender_address, &outgoing.recipient)?;
        let sender = actor(inventory, sender_address)?;
        let recipient = admitted_actor(inventory, accounting, &outgoing.recipient)?;
        self.admit_capacity(accounting)?;
        let (original, observed) = observe_file(sender, name)?;
        let identity = io::identified(&original)?;
        // Windows moves no file that is held for reading. The snapshot is compared with
        // what this look found.
        #[cfg(windows)]
        drop(original);
        refusal::clear_in(
            &sender.endpoint,
            &self.journal,
            &sender.outbox,
            &sender.staging,
            sender_address,
            name,
        )?;
        io::transfer(&sender.outbox, text, &sender.staging, text)?;
        // Retain the claim even when refusal classification cannot read the journal.
        self.retry_later(
            sender_address,
            name,
            retry::Work::Restoration(outgoing.recipient.clone()),
        );
        io::sync_directory(&sender.outbox)?;
        io::sync_directory(&sender.staging)?;
        let prepared =
            publication::prepare(&self.journal, &sender.endpoint, &recipient.endpoint, text)?;
        if !prepared.matches_source(&identity, observed.0, &observed.1) {
            return Err(MailError::Invalid(
                "changed-source: snapshot differs from inspected submission",
            ));
        }
        let now = self.tick()?;
        decision.current()?;
        let configs = decision.digests();
        let record = prepared.accept(&mut self.journal, now, decision.registry_digest, configs)?;
        self.finish(inventory, &record)
    }
}
/// Whether a failed attempt can clear without a watched change and so joins the retry clock.
/// The listed refusals clear only by the sender's own edit or a watched authorization change,
/// either of which wakes the scan that retries the letter; a timer would repeat the refusal.
fn timed_retry(error: &MailError) -> bool {
    !matches!(
        refusal::code(error),
        "invalid-name"
            | "invalid-file"
            | "oversize"
            | "unknown-recipient"
            | "retired-worker"
            | "outside-estate"
            | "not-whitelisted"
            | "unsafe-storage"
    )
}
const FALLBACK_INTERVAL: Duration = Duration::from_secs(5);
const SCAN_GAP: Duration = Duration::from_millis(250);
fn scan_delay(last: Option<Monotonic>, now: Monotonic) -> Duration {
    last.map_or(Duration::ZERO, |last| {
        SCAN_GAP.saturating_sub(now.saturating_duration_since(last))
    })
}

/// Whether two views of one address admitted the same participant.
#[cfg(unix)]
fn same_admission(target: &Actor, admitted: &Actor) -> bool {
    (target.uid, target.group, target.active) == (admitted.uid, admitted.group, admitted.active)
}

/// Whether two views of one address admitted the same participant.
#[cfg(windows)]
fn same_admission(target: &Actor, admitted: &Actor) -> bool {
    target.participant == admitted.participant && target.active == admitted.active
}

// Target resolution must not bypass the global census's collision/exclusion checks.
fn admitted_actor<'a>(
    targets: &'a KeyedInventory,
    accounting: &KeyedInventory,
    address: &String,
) -> Result<&'a Actor> {
    let target = actor(targets, address)?;
    let admitted = actor(accounting, address)?;
    if !same_admission(target, admitted) {
        return Err(MailError::Invalid(
            "changed-source: endpoint admission changed",
        ));
    }
    for (held, current) in [
        (&target.outbox, &admitted.outbox),
        (&target.inbox, &admitted.inbox),
        (&target.staging, &admitted.staging),
    ] {
        if io::identified(held)? != io::identified(current)? {
            return Err(MailError::Invalid(
                "changed-source: endpoint replaced during admission",
            ));
        }
    }
    target.endpoint.fresh()?;
    Ok(target)
}

fn actor<'a>(inventory: &'a KeyedInventory, address: &String) -> Result<&'a Actor> {
    inventory.actors.get(address).ok_or_else(|| {
        MailError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("unavailable endpoint {address}"),
        ))
    })
}
fn observe(actor: &Actor, name: &OsStr) -> Result<(u64, String)> {
    observe_file(actor, name).map(|(_, observation)| observation)
}
/// Read one submission whose owner is the sender.
#[cfg(unix)]
fn observe_file(actor: &Actor, name: &OsStr) -> Result<(std::fs::File, (u64, String))> {
    let observed = nix::sys::stat::fstatat(
        &actor.outbox,
        name,
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    )?;
    if observed.st_mode & libc::S_IFMT != libc::S_IFREG || observed.st_nlink != 1 {
        return Err(MailError::Invalid(
            "invalid-file: single-link regular submission required",
        ));
    }
    let file = io::child(&actor.outbox, Path::new(name), false)?;
    if file.metadata()?.uid() != actor.uid {
        return Err(MailError::Invalid("unsafe-storage: submitted source owner"));
    }
    let info = file.metadata()?;
    if info.dev() != observed.st_dev || info.ino() != observed.st_ino {
        return Err(MailError::Invalid(
            "changed-source: outbox entry replaced during inspection",
        ));
    }
    let bytes = io::bounded(&file, MAX_LETTER_BYTES)?;
    Ok((file, (bytes.len() as u64, digest(&bytes))))
}

/// The letter itself is held by another process, found before its claim. The mark keeps
/// it apart from every other held object of the same delivery.
#[cfg(windows)]
#[derive(Debug)]
struct LetterInUse(std::io::Error);

#[cfg(windows)]
impl std::fmt::Display for LetterInUse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(windows)]
impl std::error::Error for LetterInUse {}

/// Mark a held object as the letter; every other error passes unchanged.
#[cfg(windows)]
fn letter_in_use(error: MailError) -> MailError {
    match error {
        MailError::Io(error) if error.kind() == std::io::ErrorKind::ResourceBusy => {
            MailError::Io(std::io::Error::new(error.kind(), LetterInUse(error)))
        }
        other => other,
    }
}

#[cfg(windows)]
fn is_letter_in_use(error: &MailError) -> bool {
    matches!(error, MailError::Io(error) if matches!(error.get_ref(), Some(inner) if inner.is::<LetterInUse>()))
}

/// Read one submission from an outbox that only the sender and the service change. The
/// owner of a file on this host is the account, so the folder's rule proves the sender.
///
/// The rule proves it for the moment of the read only. A letter that a foreign writer
/// placed under an earlier, wider rule passes for the participant's once the rule is
/// repaired, where Unix still sees the foreign owner of the file. Nothing records the
/// entries that an outbox held under a foreign rule, so the directory admits no active
/// participant on this host.
///
/// # Errors
/// Refuses links, second names, foreign writers and a letter that a writer has open.
#[cfg(windows)]
fn observe_file(actor: &Actor, name: &OsStr) -> Result<(std::fs::File, (u64, String))> {
    let observed = io::observe(&actor.outbox, Path::new(name))
        .map_err(letter_in_use)?
        .ok_or_else(|| MailError::Io(std::io::ErrorKind::NotFound.into()))?;
    if observed.directory || observed.links != 1 {
        return Err(MailError::Invalid(
            "invalid-file: single-link regular submission required",
        ));
    }
    let file = open_observed(actor, name, &observed).map_err(letter_in_use)?;
    verify_outbox(
        &actor.outbox,
        &actor.participant,
        &actor.service,
        actor.active,
    )?;
    let bytes = io::bounded(&file, MAX_LETTER_BYTES)?;
    Ok((file, (bytes.len() as u64, digest(&bytes))))
}

/// Open the submission that the look found and no other one under its name.
#[cfg(windows)]
fn open_observed(actor: &Actor, name: &OsStr, observed: &io::Observed) -> Result<std::fs::File> {
    let file = io::held(&actor.outbox, Path::new(name))?;
    if io::identified(&file)? != observed.identity {
        return Err(MailError::Invalid(
            "changed-source: outbox entry replaced during inspection",
        ));
    }
    Ok(file)
}
fn retry_order(
    domain: &dyn AddressDomain,
    keys: impl IntoIterator<Item = retry::Key>,
) -> Vec<retry::Key> {
    let mut queues = BTreeMap::<String, VecDeque<OsString>>::new();
    for (sender, name) in keys {
        queues.entry(sender).or_default().push_back(name);
    }
    for names in queues.values_mut() {
        names
            .make_contiguous()
            .sort_by_cached_key(|name| sort_key(domain, name));
    }
    schedule(queues)
}
fn sort_key(domain: &dyn AddressDomain, name: &OsStr) -> (Vec<u8>, Vec<u8>) {
    name.to_str()
        .and_then(|name| domain.submission(name).ok())
        .map_or_else(
            || (Vec::new(), name.as_encoded_bytes().to_vec()),
            |outgoing| (outgoing.slug.into_bytes(), outgoing.recipient.into_bytes()),
        )
}

fn schedule(mut queues: BTreeMap<String, VecDeque<OsString>>) -> Vec<(String, OsString)> {
    let mut result = Vec::new();
    while queues.values().any(|queue| !queue.is_empty()) {
        for (sender, queue) in &mut queues {
            if let Some(name) = queue.pop_front() {
                result.push((sender.clone(), name));
            }
        }
    }
    result
}

#[cfg(all(test, unix))]
#[path = "service_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "service_windows_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "service_runtime_tests.rs"]
mod runtime_tests;
