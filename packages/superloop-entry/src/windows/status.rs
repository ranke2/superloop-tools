//! What each strength offers on this host.

use super::directory::Directory;
use super::{Endpoint, client, dispatch, exposure, pipe};
use crate::exposure::{Checked, require_record};
use crate::refusal::{Refusal, Word};
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

/// Purpose of the entry in one sentence.
pub const PURPOSE: &str = "The entry protects against accident and misdirection, not against a malicious entered process.";

/// Named limits, in the order of the strengths.
const LIMITS: &[&str] = &[
    "owner: no separation is claimed; the program only runs in one kill unit.",
    "lock: during an entry other programs of the owner can read the area, and a file they opened stays readable.",
    "lock: after a crash the area stays open until the next entry or sweep.",
    "lock: a file with a further name outside the area is not closed; it stays as readable as it is there.",
    "service: not offered. On Windows 11 build 26300, with an account with an elevated half at the local console, an entered program appears over the network name of the host with active administrators; whether it can act with those rights is unmeasured.",
    "service: a program of the owner may duplicate the token or the open files of an entered process, and that process may pass them on.",
    "service: a program that sets its own access rules, as ssh-keygen does, takes its files out of the protection; area check lists them, but only inside an entry and only afterwards.",
    "service: a private key with the inherited rule of the area is not usable for ssh-keygen, and ssh.exe is unmeasured; ssh and signing belong outside the entry.",
    "service: stored sign-ins of the owner cannot be read inside an entry; this is a restriction, not a protection.",
    "service: the data protection of the user works inside an entry and separates no loops.",
    "service: an entered program may fill its area and replace everything in it, so nothing that must bind the loop belongs there.",
    "service: some groups of the caller are absent or only refuse, so a program that needs INTERACTIVE or network access to a local pipe may fail.",
    "service: only entries from the local console are measured; one that lacks the group of a remote session is refused.",
    "service: whether an entered program gets administrator rights by asking the person is unmeasured; on Windows 11 build 26300, with an account with an elevated half at the local console, registering a scheduled task with them is refused to it. The exposure check asks neither.",
    "service: the maker of the host does not document the way of the logon; an exposure check holds for one Windows version and one installed program file, and it does not notice a changed account, a changed security policy or remote management that was turned on.",
    "service: a passed exposure check says nothing about ways that it does not try, such as remote management, the remote registry and the network address of the host.",
    "service: after a Windows update a service that an earlier build set up admits only the exposure check.",
    "service: a service that an earlier build set up does not read the record of the exposure check, so on the released Windows version a program that speaks to its pipe itself can enter without a passed check.",
    "service: a backup under the account of the owner does not reach the areas.",
    "service: an entry from an elevated window is refused.",
    "service: the limits of a job around the caller do not apply to the entered program.",
    "every strength: processes that the program leaves behind end with it, except those that the management service or an app package starts for it; the end of an entry does not prove that nobody works in the area.",
    "every strength: administrators and system services can read the area.",
];

/// Longest wait for the service while asking.
const ASK_LIMIT: Duration = Duration::from_secs(1);

/// Availability and named limits of the strengths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    /// Whether the attested service answers. It does not say that an entry succeeds.
    pub service: bool,
    /// Whether the exposure check passed on the running Windows version with the
    /// installed program file.
    pub host_checked: bool,
    /// Whether the lock strength works at the user root.
    pub lock: bool,
    /// [`PURPOSE`].
    pub purpose: &'static str,
    /// Limits of the strengths, one sentence each.
    pub limits: &'static [&'static str],
}

impl Status {
    /// The one record of `status --json`.
    #[must_use]
    pub fn json(&self) -> Value {
        json!({
            "result": "status",
            "service": self.service,
            "host_checked": self.host_checked,
            "lock": self.lock,
            "owner": true,
            "purpose": self.purpose,
            "limits": self.limits,
        })
    }

    /// The lines of `status`.
    #[must_use]
    pub fn text(&self) -> String {
        let word = |available| {
            if available {
                "available"
            } else {
                "not available"
            }
        };
        let answer = if self.service {
            "a service of an earlier build answers; this program does not enter through it\n"
        } else {
            ""
        };
        let host = if self.host_checked {
            "checked"
        } else {
            "not checked; the service strength is not offered"
        };
        format!(
            "service: {}\n{answer}running Windows version: {host}\nlock: {}\nowner: available\n{}\n{}",
            word(self.service),
            word(self.lock),
            self.purpose,
            self.limits.join("\n")
        )
    }
}

/// Ask the host without changing it.
///
/// # Errors
/// Returns the refusal of a question that has no answer.
pub fn status(endpoint: &Endpoint) -> Result<Status, Refusal> {
    let host = exposure::Host::running()?;
    status_at(endpoint, &dispatch::user_root()?, host.checked())
}

/// The answers for the profile folder `user_root` and the values `checked` of the host;
/// without them the host is unchecked.
fn status_at(
    endpoint: &Endpoint,
    user_root: &Path,
    checked: Result<Checked<'_>, Refusal>,
) -> Result<Status, Refusal> {
    let service = pipe::connect_attested(&endpoint.pipe, &client::system()?, ASK_LIMIT).map(drop);
    let lock = Directory::open_root(user_root).map(drop);
    Ok(Status {
        service: available(service)?,
        host_checked: checked
            .and_then(|checked| require_record(user_root, checked))
            .is_ok(),
        lock: available(lock)?,
        purpose: PURPOSE,
        limits: LIMITS,
    })
}

/// Tell an unavailable strength from a question without an answer. A pipe that
/// does not admit this user is no service for it.
fn available(answer: Result<(), Refusal>) -> Result<bool, Refusal> {
    match answer {
        Ok(()) => Ok(true),
        Err(refusal) => match refusal.word {
            Word::HostUnsupported
            | Word::ServerNotAttested
            | Word::VolumeUnsupported
            | Word::PathRedirected => Ok(false),
            Word::PipeFailed if refusal.os == Some(ERROR_ACCESS_DENIED) => Ok(false),
            _ => Err(refusal),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{LIMITS, PURPOSE, Status, available, status, status_at};
    use crate::exposure::{Checked, withdraw_record, write_record};
    use crate::refusal::{Refusal, Word};
    use crate::windows::{Endpoint, exposure};

    /// ´test:unit:status-tells-absence-from-an-open-question´
    #[test]
    fn status_tells_absence_from_an_open_question() {
        assert_eq!(available(Ok(())), Ok(true));
        assert_eq!(available(Err(Word::ServerNotAttested.into())), Ok(false));
        assert_eq!(
            available(Err(Refusal::with_os(Word::PipeFailed, 5))),
            Ok(false)
        );
        assert!(available(Err(Refusal::with_os(Word::PipeFailed, 6))).is_err());
        assert!(available(Err(Word::Busy.into())).is_err());
    }

    /// Both fields describe a service of an earlier build. Neither of them allows an entry,
    /// and the text says so in every case.
    ///
    /// ´claim:entry:an-answering-service-is-no-proof-of-an-entry´
    /// ´test:unit:status-names-the-untried-entry-and-the-checked-host´
    #[test]
    fn status_names_the_untried_entry_and_the_checked_host() {
        for (service, host_checked) in [(true, true), (true, false), (false, true), (false, false)]
        {
            let status = Status {
                service,
                host_checked,
                lock: true,
                purpose: PURPOSE,
                limits: LIMITS,
            };
            let record = status.json();
            assert_eq!(record["service"], service);
            assert_eq!(record["host_checked"], host_checked);

            let text = status.text();
            let lines: Vec<_> = text.lines().collect();
            assert_eq!(lines.contains(&"service: available"), service);
            assert_eq!(
                lines.contains(
                    &"a service of an earlier build answers; this program does not enter through it"
                ),
                service
            );
            assert_eq!(
                lines.contains(&"running Windows version: checked"),
                host_checked
            );
            assert_eq!(
                lines.contains(
                    &"running Windows version: not checked; the service strength is not offered"
                ),
                !host_checked
            );
            assert!(text.contains("\nservice: not offered. "));
            assert!(text.ends_with(&LIMITS.join("\n")));
        }
    }

    /// ´claim:entry:status-reports-the-record-of-the-exposure-check´
    /// ´test:unit:status-takes-the-checked-host-from-the-record´
    #[test]
    fn status_takes_the_checked_host_from_the_record() {
        let mut endpoint = Endpoint::installed().expect("endpoint");
        endpoint.pipe.push_str("-absent");
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        let this = Checked {
            windows: "10.0.12345.678",
            program: "0a1b2c3d",
        };
        let revision = Checked {
            windows: "10.0.12345.677",
            ..this
        };
        let program = Checked {
            program: "0a1b2c3e",
            ..this
        };
        let checked = |offered: Result<Checked<'_>, Refusal>| {
            let status = status_at(&endpoint, root, offered).expect("status");
            assert!(!status.service);
            status.host_checked
        };
        assert!(!checked(Ok(this)), "no record");
        write_record(root, revision).expect("record");
        assert!(!checked(Ok(this)), "another revision");
        write_record(root, program).expect("record");
        assert!(!checked(Ok(this)), "another program file");
        write_record(root, this).expect("record");
        assert!(checked(Ok(this)), "this version and program file");
        assert!(
            !checked(Err(Word::HostBuildUnchecked.into())),
            "no program file"
        );
        withdraw_record(root).expect("removed");
        assert!(!checked(Ok(this)), "withdrawn record");
    }

    /// ´test:unit:status-names-a-missing-service´
    #[test]
    fn status_names_a_missing_service() {
        let mut endpoint = Endpoint::installed().expect("endpoint");
        endpoint.pipe.push_str("-absent");
        let status = status(&endpoint).expect("status");
        assert!(!status.service);
        // `status` and `enter` ask for the same record and the same values.
        assert_eq!(
            status.host_checked,
            exposure::require_checked_host().is_ok()
        );
    }
}
