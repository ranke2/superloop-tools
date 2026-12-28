//! Protected refusal bindings; a suffix alone never excludes a submitted entry.
use super::instant::Instant;
use super::journal::{Directory, Identity, Journal, MailError, RECORD_MAX_BYTES, Result, digest};
use super::{io, store};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};
#[cfg(windows)]
use std::os::windows::{
    ffi::{OsStrExt as _, OsStringExt as _},
    io::AsHandle as _,
};
use std::path::Path;
#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{self, AccessError},
    identity::Principal,
    validate_component,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sidecar {
    version: u32,
    filename: Option<String>,
    filename_hex: String,
    bytes: Option<u64>,
    digest: Option<String>,
    code: String,
    reason: String,
    observed: Instant,
    delivery: Option<Instant>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u32,
    sender: String,
    source_hex: String,
    sidecar: String,
    identity: Identity,
    digest: String,
    source_digest: Option<String>,
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _written = write!(&mut text, "{byte:02x}");
        text
    })
}
/// The exact bytes of a submitted name.
#[cfg(unix)]
fn encoded(name: &OsStr) -> Vec<u8> {
    name.as_bytes().to_vec()
}
/// The exact 16-bit units of a submitted name, low byte first. Unpaired surrogates
/// stay, so a name that is no text still has one spelling.
#[cfg(windows)]
fn encoded(name: &OsStr) -> Vec<u8> {
    name.encode_wide().flat_map(u16::to_le_bytes).collect()
}
fn key(sender: &str, name: &OsStr) -> String {
    format!(
        "refusal-{}.toml",
        digest(&[sender.as_bytes(), b"\0", encoded(name).as_slice()].concat())
    )
}
/// Whether the sidecar of this name fits one component, in bytes.
#[cfg(unix)]
const fn sidecar_fits(name: &str) -> bool {
    name.len() + 12 <= 255
}
/// Whether the host stores the sidecar of this name as one component. A device
/// name stays reserved with the suffix.
#[cfg(windows)]
fn sidecar_fits(name: &str) -> bool {
    validate_component(format!("{name}.reason.toml").as_ref()).is_ok()
}
fn sidecar(name: &OsStr) -> String {
    name.to_str().filter(|name| sidecar_fits(name)).map_or_else(
        || format!("refusal-{}.reason.toml", digest(&encoded(name))),
        |name| format!("{name}.reason.toml"),
    )
}
pub(super) fn code(error: &MailError) -> &'static str {
    match error {
        MailError::Capacity => "service-capacity",
        MailError::Io(_) | MailError::ClockWait => "io-failure",
        MailError::Entry(reason) => entry_code(reason),
        MailError::Invalid(reason) => match reason.split(':').next().unwrap_or("") {
            "invalid-name" => "invalid-name",
            "invalid-file" => "invalid-file",
            "oversize" => "oversize",
            "unknown-recipient" => "unknown-recipient",
            "retired-worker" => "retired-worker",
            "outside-estate" => "outside-estate",
            "not-whitelisted" => "not-whitelisted",
            "invalid-directory" => "invalid-directory",
            "unsafe-storage" => "unsafe-storage",
            "changed-source" => "changed-source",
            _ => "io-failure",
        },
    }
}
fn entry_code(reason: &str) -> &'static str {
    match reason.split(':').next().unwrap_or("") {
        "anchor-declaration" => "anchor-declaration",
        "anchor-missing" => "anchor-missing",
        "anchor-transport" => "anchor-transport",
        "anchor-owner" => "anchor-owner",
        "anchor-mode" => "anchor-mode",
        "anchor-kind" => "anchor-kind",
        "anchor-identity" => "anchor-identity",
        "anchor-escape" => "anchor-escape",
        "anchor-exec" => "anchor-exec",
        "anchor-io" => "anchor-io",
        "anchor-uid-map" => "anchor-uid-map",
        // The platform layer's storage refusals carry their detail as text.
        #[cfg(windows)]
        "unsafe-storage" => "unsafe-storage",
        _ => "entry-refusal",
    }
}
/// Permission checks supplied by the endpoint's custody regime.
pub trait RefusalReadCustody {
    fn protected(&self, file: &File) -> Result<bool>;
    fn staging_owned(&self, file: &File) -> Result<bool>;
}

pub trait RefusalCustody: RefusalReadCustody {
    /// Let the participant read a new, still empty receipt.
    #[cfg(unix)]
    fn grant(&self, file: &File) -> Result<()>;
    /// Create a receipt that lets the participant read it from its first moment.
    #[cfg(windows)]
    fn create(&self, staging: &Directory, name: &str) -> Result<File>;
}

pub struct HostRefusalReadCustody;

/// Owner and mode decide who can write.
#[cfg(unix)]
impl RefusalReadCustody for HostRefusalReadCustody {
    fn protected(&self, file: &File) -> Result<bool> {
        let info = file.metadata()?;
        Ok(info.uid() == nix::unistd::geteuid().as_raw() && info.mode() & 0o222 == 0o200)
    }
    fn staging_owned(&self, file: &File) -> Result<bool> {
        Ok(file.metadata()?.uid() == nix::unistd::geteuid().as_raw())
    }
}

/// The access rule decides who can write. Readers do not matter here, as on Unix.
#[cfg(windows)]
impl RefusalReadCustody for HostRefusalReadCustody {
    fn protected(&self, file: &File) -> Result<bool> {
        match access::verify_only_trusted_can_replace(file.as_handle(), &[Principal::current()?]) {
            Ok(()) => Ok(true),
            Err(AccessError::UntrustedReplacer { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    fn staging_owned(&self, file: &File) -> Result<bool> {
        Ok(Principal::owner_of(file.as_handle())? == Principal::current()?)
    }
}

fn matches_name(
    custody: &dyn RefusalReadCustody,
    parent: &Directory,
    name: &str,
    binding: &Binding,
) -> Result<bool> {
    let file = match io::child(parent, Path::new(name), false) {
        Ok(file) => file,
        Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    Ok(custody.protected(&file)?
        && io::identified(&file)? == binding.identity
        && digest(&io::bounded_own(&file, RECORD_MAX_BYTES)?) == binding.digest)
}
/// Only a service-owned inode with a protected exact binding is a sidecar.
pub(super) fn recognized_in(
    custody: &dyn RefusalReadCustody,
    journal: &Journal,
    outbox: &Directory,
    sender: &str,
    name: &OsStr,
) -> Result<bool> {
    for entry in store::names(journal.publication_root())?
        .into_iter()
        .filter(|name| name.starts_with("refusal-"))
    {
        let binding: Binding = store::read(journal.publication_root(), &entry, RECORD_MAX_BYTES)?;
        if binding.sender == sender
            && name == OsStr::new(&binding.sidecar)
            && matches_name(custody, outbox, &binding.sidecar, &binding)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Whether the name is taken, by a link too.
#[cfg(unix)]
fn exists(parent: &File, name: &str) -> Result<bool> {
    match nix::sys::stat::fstatat(parent, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(nix::errno::Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
/// Whether the name is taken. A link refuses.
#[cfg(windows)]
fn exists(parent: &Directory, name: &str) -> Result<bool> {
    Ok(io::observe(parent, Path::new(name))?.is_some())
}
/// Whether an entry that opens has the receipt's name; the publishing rename
/// refuses every other one.
#[cfg(unix)]
#[expect(clippy::unnecessary_wraps, reason = "the Windows sibling can refuse")]
fn occupied(outbox: &Directory, name: &str) -> Result<bool> {
    Ok(io::child(outbox, Path::new(name), false).is_ok())
}
/// Whether any entry has the receipt's name. A directory and a file that another
/// process holds do not open for reading, so the look asks for no content.
#[cfg(windows)]
fn occupied(outbox: &Directory, name: &str) -> Result<bool> {
    exists(outbox, name)
}
fn temporary(key: &str) -> String {
    format!("reason-{}", digest(key.as_bytes()))
}

/// Claim before deleting: an actor swap is restored without overwriting its entry.
/// The protected binding also makes interrupted cleanup restartable.
pub(super) fn clear_in(
    custody: &dyn RefusalReadCustody,
    journal: &Journal,
    outbox: &Directory,
    staging: &Directory,
    sender: &str,
    name: &OsStr,
) -> Result<()> {
    let key = key(sender, name);
    let binding: Binding = match store::read(journal.publication_root(), &key, RECORD_MAX_BYTES) {
        Ok(binding) => binding,
        Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let claimed = format!("reap-{}", digest(key.as_bytes()));
    if !exists(staging, &claimed)? && exists(outbox, &binding.sidecar)? {
        if !matches_name(custody, outbox, &binding.sidecar, &binding)? {
            return Err(MailError::Invalid(
                "unsafe-storage: refusal sidecar replaced by actor",
            ));
        }
        io::transfer(outbox, &binding.sidecar, staging, &claimed)?;
        io::sync_directory(outbox)?;
        io::sync_directory(staging)?;
    }
    if exists(staging, &claimed)? {
        if !matches_name(custody, staging, &claimed, &binding)? {
            io::transfer(staging, &claimed, outbox, &binding.sidecar)?;
            io::sync_directory(outbox)?;
            io::sync_directory(staging)?;
            return Err(MailError::Invalid(
                "unsafe-storage: sidecar changed during cleanup",
            ));
        }
        store::remove(staging, &claimed)?;
    }
    let temporary = temporary(&key);
    if exists(staging, &temporary)? {
        if !matches_name(custody, staging, &temporary, &binding)? {
            return Err(MailError::Invalid(
                "unsafe-storage: refusal staging mismatch",
            ));
        }
        store::remove(staging, &temporary)?;
    }
    journal.remove_private(journal.publication_root(), &key)
}

/// Rebuild one component from its exact bytes.
#[cfg(unix)]
fn decoded(bytes: &[u8]) -> Option<OsString> {
    (!bytes.is_empty() && !bytes.contains(&0) && !bytes.contains(&b'/'))
        .then(|| OsStr::from_bytes(bytes).to_owned())
}
/// Rebuild one component from its 16-bit units. Both separators would leave it.
#[cfg(windows)]
fn decoded(bytes: &[u8]) -> Option<OsString> {
    let (units, odd) = bytes.as_chunks::<2>();
    let units = units
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect::<Vec<_>>();
    let excluded = [0, u16::from(b'/'), u16::from(b'\\')];
    (odd.is_empty() && !units.is_empty() && !units.iter().any(|unit| excluded.contains(unit)))
        .then(|| OsString::from_wide(&units))
}
fn raw_name(value: &str) -> Result<OsString> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MailError::Invalid("refusal filename encoding"));
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| MailError::Invalid("refusal filename encoding"))
        })
        .collect::<Result<Vec<_>>>()?;
    decoded(&bytes).ok_or(MailError::Invalid("refusal filename component"))
}

/// Whether a source holds other bytes than its receipt describes. An unreadable
/// source counts as unchanged.
fn source_changed(file: &File, prior: &str) -> bool {
    io::bounded(file, super::journal::MAX_LETTER_BYTES).is_ok_and(|bytes| prior != digest(&bytes))
}

/// Reconcile withdrawn/changed sources and service-only unpublished projections.
pub(super) fn maintain_in(
    custody: &dyn RefusalReadCustody,
    journal: &Journal,
    outbox: &Directory,
    staging: &Directory,
    sender: &str,
) -> Result<()> {
    let pending = journal
        .records()?
        .into_iter()
        .filter(|record| record.completed.is_none())
        .map(|record| (record.sender, record.outgoing))
        .collect();
    maintain_pending_in(custody, journal, outbox, staging, sender, &pending)
}

/// Reuse recovery's validated pending set; journal history is independent of the outbox.
pub(super) fn maintain_pending_in(
    custody: &dyn RefusalReadCustody,
    journal: &Journal,
    outbox: &Directory,
    staging: &Directory,
    sender: &str,
    pending: &std::collections::BTreeSet<(String, String)>,
) -> Result<()> {
    let mut temporaries = std::collections::BTreeSet::new();
    // A lookup ignores case and refuses names that the listing still shows.
    #[cfg(windows)]
    let submitted = io::names(outbox)?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    for key in store::names(journal.publication_root())?
        .into_iter()
        .filter(|name| name.starts_with("refusal-"))
    {
        let binding: Binding = store::read(journal.publication_root(), &key, RECORD_MAX_BYTES)?;
        if binding.sender != sender {
            continue;
        }
        let name = raw_name(&binding.source_hex)?;
        if binding.version != 1
            || key != self::key(sender, &name)
            || binding.sidecar != sidecar(&name)
        {
            return Err(MailError::Invalid("refusal binding mismatch"));
        }
        let source = io::held(outbox, Path::new(&name));
        #[cfg(windows)]
        let absent = !submitted.contains(&name);
        #[cfg(unix)]
        let absent = matches!(&source,Err(MailError::Io(error)) if error.kind()==std::io::ErrorKind::NotFound);
        let changed = match (&source, &binding.source_digest) {
            (Ok(file), Some(prior)) if !absent => source_changed(file, prior),
            _ => false,
        };
        if !name
            .to_str()
            .is_some_and(|name| pending.contains(&(sender.to_owned(), name.to_owned())))
            && (absent || changed)
        {
            clear_in(custody, journal, outbox, staging, sender, &name)?;
        } else {
            temporaries.insert(temporary(&key));
        }
    }
    for name in io::names(staging)? {
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with("reason-") && !temporaries.contains(name) {
            let file = io::child(staging, Path::new(name), false)?;
            if !custody.staging_owned(&file)?
                || !file.metadata()?.is_file()
                || !io::single_link(&file)?
            {
                return Err(MailError::Invalid(
                    "unsafe-storage: unbound refusal staging",
                ));
            }
            store::remove(staging, name)?;
        }
    }
    Ok(())
}

pub(super) struct Projection<'a> {
    pub sender: &'a str,
    pub name: &'a OsStr,
    pub custody: &'a dyn RefusalCustody,
    pub observation: Option<(u64, String)>,
    pub code: &'a str,
    pub reason: &'a str,
    pub now: Instant,
    pub delivery: Option<Instant>,
    pub staging_bytes: u64,
}
/// Binding is durable before the one publication rename; its exact staged inode
/// is the only sidecar this operation may complete after interruption.
pub(super) fn project(
    journal: &Journal,
    outbox: &Directory,
    staging: &Directory,
    projection: Projection<'_>,
) -> Result<()> {
    let (temporary, name) = bind(journal, outbox, staging, projection)?;
    io::transfer(staging, &temporary, outbox, &name)?;
    #[cfg(test)]
    boundary(4)?;
    io::sync_directory(outbox)?;
    io::sync_directory(staging)?;
    #[cfg(test)]
    boundary(5)?;
    Ok(())
}

/// Write and bind the receipt in staging; return its staged and its final name.
pub(super) fn bind(
    journal: &Journal,
    outbox: &Directory,
    staging: &Directory,
    projection: Projection<'_>,
) -> Result<(String, String)> {
    clear_in(
        projection.custody,
        journal,
        outbox,
        staging,
        projection.sender,
        projection.name,
    )?;
    maintain_in(
        projection.custody,
        journal,
        outbox,
        staging,
        projection.sender,
    )?;
    let name = sidecar(projection.name);
    if occupied(outbox, &name)? {
        return Err(MailError::Invalid(
            "unsafe-storage: sidecar destination collision",
        ));
    }
    let reason = Sidecar {
        version: 1,
        filename: projection.name.to_str().map(str::to_owned),
        filename_hex: hex(&encoded(projection.name)),
        bytes: projection.observation.as_ref().map(|value| value.0),
        digest: projection.observation.as_ref().map(|value| value.1.clone()),
        code: projection.code.into(),
        reason: projection.reason.into(),
        observed: projection.now,
        delivery: projection.delivery,
    };
    let bytes = store::encode(&reason)?;
    if bytes.len() as u64 > RECORD_MAX_BYTES
        || projection.staging_bytes.saturating_add(bytes.len() as u64)
            > super::journal::STAGING_MAX_BYTES
        || journal
            .journal_bytes()?
            .saturating_add(RECORD_MAX_BYTES + 2 * super::journal::SUMMARY_MAX_BYTES)
            > super::journal::JOURNAL_MAX_BYTES
    {
        return Err(MailError::Capacity);
    }
    let key = key(projection.sender, projection.name);
    let temporary = temporary(&key);
    #[cfg(unix)]
    let mut file = io::create_new(staging, &temporary)?;
    #[cfg(windows)]
    let mut file = projection.custody.create(staging, &temporary)?;
    #[cfg(test)]
    boundary(1)?;
    #[cfg(unix)]
    projection.custody.grant(&file)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    io::sync_directory(staging)?;
    #[cfg(test)]
    boundary(2)?;
    let binding = Binding {
        version: 1,
        sender: projection.sender.into(),
        source_hex: hex(&encoded(projection.name)),
        sidecar: name.clone(),
        identity: io::identified(&file)?,
        digest: digest(&bytes),
        source_digest: reason.digest,
    };
    journal.write_private(journal.publication_root(), &key, &binding, false)?;
    #[cfg(test)]
    boundary(3)?;
    Ok((temporary, name))
}

#[cfg(test)]
thread_local! { pub(super) static STOP: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
fn boundary(point: u8) -> Result<()> {
    if STOP.with(|stop| stop.get() == point) {
        return Err(MailError::Invalid("fixture interruption"));
    }
    Ok(())
}

#[cfg(all(test, windows))]
#[path = "refusal_windows_tests.rs"]
mod tests;
