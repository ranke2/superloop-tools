//! Delivery commands on Windows.
//!
//! The Unix sibling enters a namespace and drops to the numeric service identity. Here
//! the identity of the delivery service is a group mark in the process token, and a
//! command derives it from a role of the platform layer. The layer has no such role, so
//! every command refuses by name before it reads anything. The steps behind that refusal
//! are complete and take the identity as a value.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use serde::Deserialize;
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, TokenIdentity, owner_and_host};

use super::directory::{Directory, configuration_file};
use super::journal::{Directory as Held, Journal, MailError, Result};
use super::notify::Notifications;
use super::publication::Durability;
use super::service::{Service, Wake};
use super::{io, provision, worker_provision};
use crate::LoopError;

const USAGE: MailError =
    MailError::Invalid("usage: superloop-mail {serve|scan|initialize} HOST_HOME");

pub(super) const SETTINGS: &str = "mail-service.toml";
/// The settings that provisioning writes.
pub(super) const INITIAL_SETTINGS: &str =
    "version = 1\nrole = \"mail\"\ndurability = \"requested\"\n";
const MAX_SETTINGS_BYTES: u64 = 4096;

/// The settings name a role and never an identifier.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    version: u32,
    role: String,
    durability: String,
}

/// Read the owner's service settings and return the declared durability.
///
/// # Errors
/// Refuses a file that others can replace, unknown fields and a stronger declaration
/// than requested write-through.
pub(super) fn settings(home: &Path) -> Result<Durability> {
    let file = configuration_file(&home.join(".config/loops").join(SETTINGS))?;
    parse_settings(&io::bounded_settled(
        &file,
        MAX_SETTINGS_BYTES,
        &owner_and_host()?,
    )?)
}

fn parse_settings(bytes: &[u8]) -> Result<Durability> {
    let settings: Settings = toml::from_str(
        std::str::from_utf8(bytes)
            .map_err(|_| MailError::Invalid("invalid-directory: service settings encoding"))?,
    )
    .map_err(|_| MailError::Invalid("invalid-directory: service settings schema"))?;
    if settings.version != 1 || settings.role != "mail" {
        return Err(MailError::Invalid(
            "unsafe-storage: service role is not established",
        ));
    }
    if settings.durability != "requested" {
        return Err(MailError::Invalid(
            "durability-undeclared: mail service settings require requested write-through",
        ));
    }
    Ok(Durability::Requested)
}

fn unsupported(command: &str, property: &str) -> MailError {
    MailError::Entry(LoopError::host_unsupported(command, property).to_string())
}

/// Derive the identity of the delivery service.
///
/// # Errors
/// Always refuses: the platform layer has no role for the service, and an identity from
/// the caller would let any process of the account act as the service.
pub(super) fn service_identity(command: &str) -> Result<Principal> {
    Err(unsupported(command, "mail-service-identity"))
}

/// Whether the token of this process carries the identity.
pub(super) fn holds(identity: &Principal) -> Result<bool> {
    let token = TokenIdentity::current()?;
    Ok(token.user == *identity
        || token.container.as_ref() == Some(identity)
        || token.groups.contains(identity))
}

/// Require that this process is the delivery service.
pub(super) fn require_service(service: &Principal) -> Result<()> {
    if holds(service)? {
        Ok(())
    } else {
        Err(MailError::Invalid(
            "unsafe-storage: dedicated service identity required",
        ))
    }
}

/// Hold the directory of the service journal.
pub(super) fn journal_root(home: &Path) -> Result<Held> {
    Ok(Dir::open_root(&home.join(".var/loops/.mail-service"))?)
}

fn initialize(home: &Path, service: &Principal) -> Result<()> {
    settings(home)?;
    require_service(service)?;
    Journal::create(journal_root(home)?)?;
    Ok(())
}

fn open(home: &Path, service: Principal) -> Result<Service> {
    let durability = settings(home)?;
    require_service(&service)?;
    let journal = Journal::open(journal_root(home)?)?;
    let directory = Directory {
        home: home.to_owned(),
        service,
        durability,
    };
    Ok(Service::new(directory, journal))
}

fn scan(home: &Path, service: Principal, report: &mut dyn Write) -> Result<()> {
    let mut service = open(home, service)?;
    for failure in service.scan()? {
        writeln!(report, "{failure}")?;
    }
    service.publish_activity();
    Ok(())
}

/// Deliver until a pass fails as a whole.
fn serve(home: &Path, service: Principal) -> Result<()> {
    let mut service = open(home, service)?;
    let mut notifications = Notifications::new();
    let mut failures = service.scan_watching(&mut notifications)?;
    loop {
        for failure in failures {
            tracing::debug!(reason = %failure, "mail scan condition");
        }
        failures = match service.wait_for_change(&mut notifications)? {
            Wake::Scan => service.scan_watching(&mut notifications)?,
            Wake::Senders(senders) => service.scan_selected(&mut notifications, senders)?,
            Wake::Maintenance => service.maintain(&mut notifications)?,
            Wake::Retry => service.retry_due(),
        };
    }
}

fn run(arguments: &[OsString], report: &mut dyn Write) -> Result<()> {
    let word = arguments
        .first()
        .and_then(|word| word.to_str())
        .unwrap_or_default();
    let command = format!("superloop-mail {word}");
    match word {
        "migrate" | "_mail-migration-inventory" => Err(unsupported(&command, "linux-mail-layout")),
        "_serve" => Err(unsupported(&command, "namespace-entry")),
        "_mail-configure" | "_mail-journal" => {
            provision::run(arguments, &service_identity(&command)?)
        }
        "_mail-worker-state" | "_mail-worker-pins" => {
            worker_provision::run(arguments, &service_identity(&command)?)
        }
        "serve" | "scan" | "initialize" => {
            let service = service_identity(&command)?;
            let [_, home] = arguments else {
                return Err(USAGE);
            };
            let home = Path::new(home);
            match word {
                "serve" => serve(home, service),
                "scan" => scan(home, service, report),
                _ => initialize(home, &service),
            }
        }
        _ => Err(USAGE),
    }
}

/// The `superloop-mail` entry. Every command refuses by name with status 2 before it
/// reads anything, because no service identity can be derived.
pub fn entry(arguments: &[OsString], report: &mut dyn Write) -> u8 {
    match run(arguments, report) {
        Ok(()) => 0,
        Err(error) => {
            let _written = writeln!(report, "{error}");
            if matches!(error, MailError::Invalid(_) | MailError::Entry(_)) {
                2
            } else {
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::provision::tests::{Fixture, settled, stranger};
    use super::*;

    /// ´claim:loophome:windows-mail-settings-require-the-mail-role-and-requested-durability´
    /// ´test:unit:windows-mail-settings-name-a-role-and-requested-durability´
    #[test]
    fn windows_mail_settings_name_a_role_and_requested_durability() {
        assert_eq!(
            parse_settings(INITIAL_SETTINGS.as_bytes()).expect("initial settings"),
            Durability::Requested
        );
        for (source, reason) in [
            (
                "version = 2\nrole = \"mail\"\ndurability = \"requested\"\n",
                "unsafe-storage: service role is not established",
            ),
            (
                "version = 1\nrole = \"loop\"\ndurability = \"requested\"\n",
                "unsafe-storage: service role is not established",
            ),
            (
                "version = 1\nrole = \"mail\"\ndurability = \"synced\"\n",
                "durability-undeclared: mail service settings require requested write-through",
            ),
            (
                "version = 1\nrole = \"mail\"\ndurability = \"requested\"\ndurable_sync = true\n",
                "invalid-directory: service settings schema",
            ),
            (
                "version = 1\nuid = 42000\ncrash_consistent_rename = true\ndurable_sync = true\n",
                "invalid-directory: service settings schema",
            ),
            (
                "version = 1\nrole = \"mail\"\n",
                "invalid-directory: service settings schema",
            ),
        ] {
            let error = parse_settings(source.as_bytes()).expect_err(source);
            assert_eq!(error.to_string(), reason, "{source}");
        }
        assert_eq!(
            parse_settings(&[0xff]).expect_err("encoding").to_string(),
            "invalid-directory: service settings encoding"
        );
    }

    /// ´claim:loophome:windows-mail-initialization-requires-settings-the-held-identity-and-an-empty-journal´
    /// ´test:unit:windows-mail-commands-require-settings-and-the-held-identity´
    #[test]
    fn windows_mail_commands_require_settings_and_the_held_identity() {
        let fixture = Fixture::new();
        let held = Principal::current().expect("identity");
        assert!(matches!(
            initialize(&fixture.home, &held),
            Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        fixture.configure(SETTINGS, INITIAL_SETTINGS);
        fixture.private(".var/loops/.mail-service");
        for refused in [
            initialize(&fixture.home, &stranger()),
            scan(&fixture.home, stranger(), &mut Vec::new()),
        ] {
            assert_eq!(
                refused.expect_err("foreign identity").to_string(),
                "unsafe-storage: dedicated service identity required"
            );
        }
        let journal = fixture.home.join(".var/loops/.mail-service");
        assert_eq!(std::fs::read_dir(&journal).expect("journal").count(), 0);
        initialize(&fixture.home, &held).expect("empty journal");
        assert_eq!(
            initialize(&fixture.home, &held)
                .expect_err("existing journal")
                .to_string(),
            "journal is not empty"
        );
    }

    /// A pass over a provisioned loop names the loop and its reason.
    ///
    /// ´claim:loophome:windows-mail-scan-reports-a-withheld-loop-with-its-reason´
    /// ´test:unit:windows-mail-scan-reports-each-withheld-loop´
    #[test]
    fn windows_mail_scan_reports_each_withheld_loop() {
        let fixture = Fixture::new();
        provision::provision(&fixture.home, "alpha", &stranger(), settled).expect("provisioned");
        let mut report = Vec::new();
        scan(
            &fixture.home,
            Principal::current().expect("identity"),
            &mut report,
        )
        .expect("pass");
        let report = String::from_utf8(report).expect("report");
        assert!(
            report.contains("alpha: unsafe-storage: colliding actor identities\n"),
            "{report}"
        );
    }
}
