//! Windows sibling of the door's sign-in publication into an entered loop.
//!
//! The private word `_door-sign-in` of this program takes the place of the Python
//! receiver. The registered entry starts it in the loop. It receives the access-only
//! projection on its standard input, and no argument or environment entry carries it.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use loop_home::registry::Boundary;
use serde_json::{Value, json};
use superloop_cli_common::platform::dir::Kind;
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role};

use super::claude::{checked_file, ensure_dir, require_entry};
use super::form::{MAX_AUTH_BYTES, door_lifetime, failure};
use super::{DoorAuthority, atomic_file, door_authority, open_dir, run_bounded, try_lock_dir};
use crate::account::Account;
use crate::caller_home;
use crate::door::agent::LoopIdentity;
use crate::error::LaneError;
use crate::held::{LockMode, within_hold_limit};
use crate::host_refusal::detail;
use crate::pinned::owner_executable;
use crate::route_child::RouteCommand;

const COMMAND: &str = "_door-sign-in";
const AUTH_FILE: &str = "auth.json";
/// Longest time that the receiver may take.
const RECEIVER_LIMIT: Duration = Duration::from_secs(10);
/// Part of that time that stays for the last attempt at a held file and the cleanup.
const CLEANUP: Duration = Duration::from_secs(2);
const RECEIPT_BYTES: usize = 8192;

/// Publish one access-only projection through the registered loop entry. The caller
/// holds the guard of [`super::try_lock`] and drops it before a vendor program starts.
///
/// The program of the receiver is `superloop-lane.exe` beside the calling program.
///
/// # Errors
///
/// `identity-strength-insufficient` for a loop that the entry service does not separate,
/// and while that service does not answer, before the sign-in is read. Then refuses missing authority, a stop, insufficient
/// lifetime, or a publication that the receiver did not confirm.
pub fn publish_door_under_lock(
    owner_home: &Path,
    loop_name: &str,
    entry: &Path,
    private_home: &Path,
    identity: LoopIdentity,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<Value, LaneError> {
    publish_door_with(
        ask_service,
        owner_home,
        loop_name,
        entry,
        private_home,
        identity,
        deadline,
        stopped,
    )
}

#[allow(clippy::too_many_arguments)] // the publication's inputs and the service's answer
fn publish_door_with(
    service: ServiceQuestion,
    owner_home: &Path,
    loop_name: &str,
    entry: &Path,
    private_home: &Path,
    identity: LoopIdentity,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<Value, LaneError> {
    require_service(COMMAND, loop_name, identity, service)?;
    let receiver = std::env::current_exe()
        .map_err(|error| failure("credential-door-publication", error.to_string()))?
        .with_file_name("superloop-lane.exe");
    owner_executable(entry, Account::Owner)?;
    owner_executable(&receiver, Account::Owner)?;
    let authority = door_authority(owner_home, loop_name, deadline, stopped)?;
    let command = receiver_command(
        owner_home,
        loop_name,
        entry,
        &receiver,
        private_home,
        deadline.saturating_duration_since(Instant::now()),
    );
    deliver(
        command,
        &authority,
        loop_name,
        private_home,
        deadline,
        stopped,
    )
}

/// Ask for `command` whether the entry service can be relied on, and name the reason if not.
pub type ServiceQuestion = fn(command: &str) -> Result<(), String>;

/// Ask `loop-home` for the entry service, which refuses every command because the service is
/// not offered.
pub fn ask_service(command: &str) -> Result<(), String> {
    loop_home::require_entry_service(command).map_err(|refusal| {
        let refusal = refusal.message();
        // The caller words the refusal itself, with its loop.
        refusal
            .strip_prefix("identity-strength-insufficient: ")
            .and_then(|text| text.strip_prefix(command))
            .and_then(|text| text.strip_prefix(" requires the entry service: "))
            .unwrap_or(refusal)
            .to_owned()
    })
}

/// Require a loop whose processes carry a marker of their own, and return the marker: with
/// any other separation the owner's programs, and those of other loops, could read what
/// belongs to the loop.
///
/// The boundary is judged first, then the answer of `service`, then the marker: a marker can
/// have a name although nothing issues it.
///
/// # Errors
///
/// `identity-strength-insufficient` for another boundary, for a service that does not answer
/// and for a marker without a measured form; `name-not-representable` for a loop name that
/// gives no marker.
pub fn require_service(
    command: &str,
    loop_name: &str,
    identity: LoopIdentity,
    service: ServiceQuestion,
) -> Result<Principal, LaneError> {
    let refused = |reason: &str| {
        failure(
            "identity-strength-insufficient",
            format!(
                "{command} requires the entry service; loop {loop_name} declares {}{reason}",
                identity.as_str()
            ),
        )
    };
    if identity != Boundary::EntryService {
        return Err(refused(""));
    }
    service(command).map_err(|reason| refused(&format!(": {reason}")))?;
    Principal::for_role(loop_name, Role::Loop).map_err(|error| match error {
        IdentityError::RoleName => misnamed(command, loop_name),
        error => refused(&format!(": {}", detail(&error))),
    })
}

/// Refuse a loop name that gives no marker. The name is wrong, whatever the service answers.
pub fn misnamed(command: &str, loop_name: &str) -> LaneError {
    failure(
        "name-not-representable",
        format!(
            "{command} requires a loop name of at most 64 lower-case letters, digits and hyphens that starts with no hyphen and is no device name; found {loop_name}"
        ),
    )
}

/// Answers that stand for the installed service, so that no test depends on this machine.
#[cfg(test)]
pub mod answers {
    #[allow(clippy::unnecessary_wraps)] // the form of the question
    pub const fn yes(_command: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn no(_command: &str) -> Result<(), String> {
        Err("no program is installed".into())
    }
}

fn receiver_command(
    owner_home: &Path,
    loop_name: &str,
    entry: &Path,
    receiver: &Path,
    private_home: &Path,
    remaining: Duration,
) -> RouteCommand {
    let mut environment = vec![("USERPROFILE".into(), owner_home.into())];
    // The entry finds the installed service below the program folder.
    for name in ["SystemRoot", "ProgramFiles"] {
        environment.extend(std::env::var_os(name).map(|value| (name.into(), value)));
    }
    RouteCommand {
        program: entry.into(),
        arguments: vec![
            "enter".into(),
            loop_name.into(),
            "--".into(),
            receiver.into(),
            COMMAND.into(),
            loop_name.into(),
            private_home.into(),
            remaining.as_millis().to_string().into(),
        ],
        environment,
        directory: owner_home.into(),
    }
}

/// Hand the projection to the receiver and require its receipt. No receiver starts for a
/// projection above its limit, or after a stop or the deadline.
fn deliver(
    command: RouteCommand,
    authority: &DoorAuthority,
    loop_name: &str,
    private_home: &Path,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<Value, LaneError> {
    let unconfirmed = |reason: &str| failure("credential-door-publication", reason);
    if authority.bytes.len() as u64 > MAX_AUTH_BYTES {
        return Err(unconfirmed("projection exceeds limit"));
    }
    if Instant::now() >= deadline || stopped() {
        return Err(failure(
            "credential-door-timeout",
            "publication time exhausted",
        ));
    }
    let (status, receipt) =
        run_bounded(command, &authority.bytes, deadline, stopped, RECEIPT_BYTES).map_err(
            |kind| match kind {
                "deadline" | "cancelled" => failure("credential-door-timeout", kind),
                kind => unconfirmed(kind),
            },
        )?;
    if !status.success() {
        return Err(unconfirmed("receiver refused"));
    }
    let receipt: Value =
        serde_json::from_slice(&receipt).map_err(|_| unconfirmed("receiver report invalid"))?;
    if receipt["published"] != true
        || receipt["loop"] != loop_name
        || receipt["path"].as_str() != destination(private_home).to_str()
    {
        return Err(unconfirmed("receiver report unconfirmed"));
    }
    door_lifetime(authority.expires_unix, deadline, stopped)?;
    Ok(json!({
        "expires_unix": authority.expires_unix,
        "refresh_due_unix": authority.refresh_due_unix,
        "refreshed": authority.refreshed,
    }))
}

fn destination(private_home: &Path) -> PathBuf {
    private_home.join(".codex").join(AUTH_FILE)
}

/// Answer the private word `_door-sign-in LOOP PRIVATE_HOME REMAINING_MS`: receive a
/// projection on standard input and publish it in the entered loop.
///
/// # Errors
///
/// Refuses malformed words as `usage`, and a process that did not enter the loop as
/// `identity-strength-insufficient` before it reads its input. Then refuses another home
/// than the entered one, a projection that is late or not access-only, and an unsafe
/// destination. No refusal quotes the content.
pub fn receive_door_sign_in(words: &[OsString]) -> Result<Value, LaneError> {
    let malformed = || failure("usage", "_door-sign-in LOOP PRIVATE_HOME REMAINING_MS");
    let [loop_name, home, remaining] = words else {
        return Err(malformed());
    };
    let loop_name = loop_name.to_str().ok_or_else(malformed)?;
    let remaining = remaining
        .to_str()
        .and_then(|text| text.parse().ok())
        .map(Duration::from_millis)
        .ok_or_else(malformed)?;
    require_entry(COMMAND, loop_name)?;
    let home = Path::new(home);
    if caller_home()? != home || !home.ends_with("private") {
        return Err(failure(
            "door-projection-entry-identity",
            "the entered profile is not the named private home",
        ));
    }
    let deadline = Instant::now() + remaining.min(RECEIVER_LIMIT);
    let bytes = read_projection(std::io::stdin(), deadline)?;
    publish_received(loop_name, home, &bytes, deadline)
}

fn late() -> LaneError {
    failure(
        "door-projection-receiver-deadline",
        "publication time exhausted",
    )
}

/// Read the input to its end. A reader that waits past the deadline is left behind and
/// ends with the process.
fn read_projection(
    input: impl Read + Send + 'static,
    deadline: Instant,
) -> Result<Vec<u8>, LaneError> {
    let (sender, received) = channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = input.take(MAX_AUTH_BYTES + 1).read_to_end(&mut bytes);
        // The receiver is gone when the deadline has passed.
        drop(sender.send(read.map(|_| bytes)));
    });
    match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) => Ok(bytes),
        Err(RecvTimeoutError::Timeout) => Err(late()),
        _ => Err(failure(
            "door-projection-io",
            "standard input cannot be read",
        )),
    }
}

/// Accept exactly the access-only form, whose renewing secret is empty.
fn check_projection(bytes: &[u8]) -> Result<(), LaneError> {
    let shape = || {
        failure(
            "door-projection-shape",
            "projection has another form than the door's",
        )
    };
    if bytes.is_empty() || bytes.len() as u64 > MAX_AUTH_BYTES {
        return Err(failure(
            "door-projection-size",
            "projection is empty or exceeds its limit",
        ));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| shape())?;
    let exact = |value: &Value, fields: [&str; 4]| {
        value.as_object().is_some_and(|object| {
            object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
        })
    };
    if !exact(
        &value,
        ["auth_mode", "OPENAI_API_KEY", "tokens", "last_refresh"],
    ) || value["auth_mode"] != "chatgptAuthTokens"
        || !value["OPENAI_API_KEY"].is_null()
        || !value["last_refresh"].is_string()
    {
        return Err(shape());
    }
    let tokens = &value["tokens"];
    if !exact(
        tokens,
        ["id_token", "access_token", "refresh_token", "account_id"],
    ) || tokens["refresh_token"] != ""
        || ["id_token", "access_token", "account_id"]
            .iter()
            .any(|field| tokens[*field].as_str().is_none_or(str::is_empty))
    {
        return Err(failure(
            "door-projection-renewable-or-incomplete",
            "projection carries a renewing secret or lacks a token",
        ));
    }
    Ok(())
}

fn publish_received(
    loop_name: &str,
    home: &Path,
    bytes: &[u8],
    deadline: Instant,
) -> Result<Value, LaneError> {
    check_projection(bytes)?;
    let config = ensure_dir(&open_dir(home)?, ".codex")?;
    let _lock = try_lock_dir(&config, LockMode::Exclusive)?;
    // Under the lock, a staged file belongs to a receiver that was ended.
    let entries = config
        .read_dir()
        .map_err(|error| failure("door-projection-io", detail(&error)))?;
    for entry in entries {
        let Some(name) = entry.name.to_str().filter(|name| is_staged(name)) else {
            continue;
        };
        checked_file(&config, name, "door-projection-stale-temporary-custody")?;
        config
            .remove(OsStr::new(name), Kind::File)
            .map_err(|error| failure("door-projection-io", detail(&error)))?;
    }
    checked_file(
        &config,
        AUTH_FILE,
        "door-projection-destination-owner-mode-type",
    )?;
    if Instant::now() >= deadline {
        return Err(late());
    }
    // The caller ends this program at the deadline, and a staged projection would stay.
    let wait = deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(CLEANUP);
    within_hold_limit(wait, || atomic_file(&config, AUTH_FILE, bytes, None))?;
    Ok(json!({
        "published": true,
        "loop": loop_name,
        "path": destination(home),
        "byte_count": bytes.len(),
    }))
}

/// Whether a name has the form that [`atomic_file`] gives a staged sign-in.
fn is_staged(name: &str) -> bool {
    name.strip_prefix(".auth.json-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|nonce| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::Cursor;
    use std::os::windows::fs::OpenOptionsExt as _;

    use super::super::form::Source;
    use super::super::form::fixtures::source;
    use super::super::now_seconds;
    use super::*;
    use crate::pinned::fixtures::{file, folder, private, shared, system_program};

    const LIMIT: Duration = Duration::from_secs(60);

    fn refusal<T>(result: Result<T, LaneError>) -> LaneError {
        let error = result.err().expect("named refusal");
        assert_eq!(error.status, 2, "{error}");
        error
    }

    fn projection(label: &str) -> Vec<u8> {
        let mut document = source(1_800_000_000, "secret");
        document["tokens"]["account_id"] = json!(label);
        Source::parse(document).expect("source").worker_file()
    }

    fn receive(home: &Path, bytes: &[u8]) -> Result<Value, LaneError> {
        publish_received("alpha", home, bytes, Instant::now() + LIMIT)
    }

    /// The owner's home is empty, so a refusal after the sign-in was read has another
    /// name.
    ///
    /// ´test:unit:windows-door-sign-in-requires-the-entry-service´
    #[test]
    fn windows_door_sign_in_requires_the_entry_service() {
        let home = tempfile::tempdir().expect("fixture");
        for (identity, declared) in [
            (Boundary::Owner, "owner"),
            (Boundary::Lock, "lock"),
            (Boundary::EntryService, "entry-service"),
        ] {
            let error = refusal(publish_door_with(
                answers::no,
                home.path(),
                "alpha",
                &system_program("cmd.exe"),
                &home.path().join("private"),
                identity,
                Instant::now() + LIMIT,
                &|| false,
            ));
            assert_eq!(error.kind, "identity-strength-insufficient");
            assert!(
                error.detail.starts_with(&format!(
                    "_door-sign-in requires the entry service; loop alpha declares {declared}"
                )),
                "{error}"
            );
        }
        let words = ["alpha", r"D:\loops\alpha\private", "1000"].map(OsString::from);
        assert_eq!(
            refusal(receive_door_sign_in(&words)).kind,
            "identity-strength-insufficient"
        );
        assert_eq!(refusal(receive_door_sign_in(&words[..2])).kind, "usage");
        assert_eq!(
            std::fs::read_dir(home.path()).expect("home").count(),
            0,
            "a refusal creates nothing"
        );
    }

    /// Only the declared entry service is asked. With its answer the marker decides, which
    /// has a name on a host with a measured form.
    ///
    /// ´test:unit:windows-service-check-judges-boundary-then-answer-then-marker´
    #[test]
    fn windows_service_check_judges_boundary_then_answer_then_marker() {
        let require = |loop_name: &str, identity, service: ServiceQuestion| {
            require_service("fixture", loop_name, identity, service)
        };
        for (identity, declared) in [(Boundary::Owner, "owner"), (Boundary::Lock, "lock")] {
            for service in [answers::yes, answers::no as ServiceQuestion] {
                assert_eq!(
                    refusal(require("alpha", identity, service)).line(),
                    format!(
                        "identity-strength-insufficient: fixture requires the entry service; loop alpha declares {declared}"
                    )
                );
            }
        }
        assert_eq!(
            refusal(require("alpha", Boundary::EntryService, answers::no)).line(),
            "identity-strength-insufficient: fixture requires the entry service; loop alpha declares entry-service: no program is installed"
        );
        let answered = require("alpha", Boundary::EntryService, answers::yes);
        match Principal::for_role("alpha", Role::Loop) {
            Ok(marker) => assert_eq!(answered.expect("named marker"), marker),
            Err(_) => assert_eq!(refusal(answered).kind, "identity-strength-insufficient"),
        }
    }

    /// ´test:unit:windows-loop-name-without-a-marker-is-no-absent-service´
    #[test]
    fn windows_loop_name_without_a_marker_is_no_absent_service() {
        let long = "a".repeat(65);
        let error = misnamed("fixture", &long);
        assert_eq!((error.status, error.kind), (2, "name-not-representable"));
        assert!(error.detail.ends_with(&long), "{error}");
        assert!(!error.detail.contains("service"), "{error}");
        // Without a measured form the host names no marker and judges no name.
        if Principal::for_role("alpha", Role::Loop).is_ok() {
            let refused = require_service("fixture", &long, Boundary::EntryService, answers::yes);
            assert_eq!(refusal(refused).line(), error.line());
        }
    }

    /// ´test:unit:windows-door-receiver-replaces-only-with-access-only-content´
    #[test]
    fn windows_door_receiver_replaces_only_with_access_only_content() {
        let root = tempfile::tempdir().expect("fixture");
        let home = folder(root.path(), "private", &private());
        let first = projection("first");
        let report = receive(&home, &first).expect("published");
        assert_eq!(
            report,
            json!({"published": true, "loop": "alpha", "path": destination(&home),
                "byte_count": first.len()})
        );
        let stored = || std::fs::read(destination(&home)).expect("published file");
        assert_eq!(stored(), first);

        let renewable = source(1_800_000_000, "secret");
        let mut with_secret: Value = serde_json::from_slice(&first).expect("projection");
        with_secret["tokens"]["refresh_token"] = json!("fixture-secret");
        for (bytes, kind) in [
            (Vec::new(), "door-projection-size"),
            (vec![b' '; 65_537], "door-projection-size"),
            (b"{".to_vec(), "door-projection-shape"),
            (renewable.to_string().into_bytes(), "door-projection-shape"),
            (
                with_secret.to_string().into_bytes(),
                "door-projection-renewable-or-incomplete",
            ),
        ] {
            let error = refusal(receive(&home, &bytes));
            assert_eq!(error.kind, kind);
            assert!(!error.detail.contains("secret\""), "{error}");
        }
        let late = publish_received("alpha", &home, &projection("late"), Instant::now());
        assert_eq!(refusal(late).kind, "door-projection-receiver-deadline");
        assert_eq!(stored(), first);

        let second = projection("second");
        receive(&home, &second).expect("replaced");
        assert_eq!(stored(), second);
    }

    /// A program that opened the old file without sharing deletion stops the
    /// replacement.
    ///
    /// ´test:unit:windows-door-interrupted-publication-keeps-the-old-file´
    #[test]
    fn windows_door_interrupted_publication_keeps_the_old_file() {
        const SHARE_READ: u32 = 0x1;
        let root = tempfile::tempdir().expect("fixture");
        let home = folder(root.path(), "private", &private());
        let first = projection("first");
        receive(&home, &first).expect("published");
        let config = home.join(".codex");
        let staged = || {
            std::fs::read_dir(&config)
                .expect("folder")
                .filter_map(|entry| entry.expect("entry").file_name().into_string().ok())
                .filter(|name| is_staged(name))
                .count()
        };
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .open(destination(&home))
            .expect("holder");
        let error = refusal(receive(&home, &projection("second")));
        assert_eq!(error.kind, "credential-publish");
        drop(holder);
        assert_eq!(std::fs::read(destination(&home)).expect("old file"), first);
        assert_eq!(staged(), 0);

        // The rest of an ended receiver goes with the next one; a similar name stays.
        let rest = format!(".auth.json-{}.tmp", "a".repeat(32));
        file(&config, &rest, &private(), b"rest");
        file(&config, ".auth.json-other.tmp", &private(), b"kept");
        receive(&home, &first).expect("published");
        assert_eq!(staged(), 0);
        assert!(config.join(".auth.json-other.tmp").exists());

        file(&config, &rest, &shared(), b"foreign");
        assert_eq!(
            refusal(receive(&home, &first)).kind,
            "door-projection-stale-temporary-custody"
        );
        assert!(config.join(&rest).exists());
    }

    /// The deadline is far below the limit that the publication has without it.
    ///
    /// ´test:unit:windows-door-receiver-gives-up-a-held-file-before-its-deadline´
    #[test]
    fn windows_door_receiver_gives_up_a_held_file_before_its_deadline() {
        let root = tempfile::tempdir().expect("fixture");
        let home = folder(root.path(), "private", &private());
        let first = projection("first");
        receive(&home, &first).expect("published");
        let holder = crate::held::holds::open(&destination(&home));
        let deadline = Instant::now() + Duration::from_secs(5);
        let held = publish_received("alpha", &home, &projection("second"), deadline);
        assert!(Instant::now() < deadline);
        assert_eq!(refusal(held).kind, "credential-publish");
        drop(holder);
        assert_eq!(std::fs::read(destination(&home)).expect("old file"), first);
        let names = std::fs::read_dir(home.join(".codex")).expect("folder");
        let names = names.map(|entry| entry.expect("entry").file_name());
        assert!(
            !names
                .filter_map(|name| name.into_string().ok())
                .any(|name| is_staged(&name))
        );
    }

    /// ´test:unit:windows-door-receiver-changes-nothing-under-a-foreign-lock´
    #[test]
    fn windows_door_receiver_changes_nothing_under_a_foreign_lock() {
        let root = tempfile::tempdir().expect("fixture");
        let home = folder(root.path(), "private", &private());
        let first = projection("first");
        receive(&home, &first).expect("published");
        let config = home.join(".codex");
        let rest = format!(".auth.json-{}.tmp", "a".repeat(32));
        file(&config, &rest, &private(), b"staged by the holder");
        let held = open_dir(&config).expect("folder");
        let lock = try_lock_dir(&held, LockMode::Exclusive).expect("free lock");
        let second = projection("second");
        assert_eq!(
            refusal(receive(&home, &second)).kind,
            "credential-lock-busy"
        );
        assert_eq!(std::fs::read(destination(&home)).expect("old file"), first);
        assert!(config.join(&rest).exists());
        drop(lock);
        receive(&home, &second).expect("published after the holder");
        assert_eq!(std::fs::read(destination(&home)).expect("new file"), second);
    }

    /// ´test:unit:windows-door-receiver-stops-waiting-for-its-input´
    #[test]
    fn windows_door_receiver_stops_waiting_for_its_input() {
        struct Silent;
        impl Read for Silent {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(LIMIT);
                Ok(0)
            }
        }
        let started = Instant::now();
        let error = refusal(read_projection(Silent, started + Duration::from_millis(50)));
        assert_eq!(error.kind, "door-projection-receiver-deadline");
        assert!(started.elapsed() < LIMIT);
        let long = Cursor::new(vec![b'x'; 70_000]);
        let bytes = read_projection(long, Instant::now() + LIMIT).expect("bounded input");
        assert_eq!(bytes.len(), 65_537);
    }

    /// The stand-in copies its input, so the input is the receipt.
    ///
    /// ´test:unit:windows-door-publication-needs-a-matching-receipt´
    #[test]
    fn windows_door_publication_needs_a_matching_receipt() {
        let home = Path::new(r"D:\loops\alpha\private");
        let expires_unix = now_seconds().expect("clock") + 7200;
        let deliver = |receipt: &Value, pattern: &str, stopped: bool| {
            let mut command = receiver_command(
                &std::env::temp_dir(),
                "alpha",
                &system_program("findstr.exe"),
                Path::new("unused"),
                home,
                LIMIT,
            );
            command.arguments = vec![pattern.into()];
            let authority = DoorAuthority {
                bytes: format!("{receipt}\n").into_bytes(),
                expires_unix,
                refresh_due_unix: expires_unix - 600,
                refreshed: false,
            };
            // The first look comes before the start, so this stop meets a running receiver.
            let looks = Cell::new(0);
            super::deliver(
                command,
                &authority,
                "alpha",
                home,
                Instant::now() + LIMIT,
                &|| {
                    looks.set(looks.get() + 1);
                    stopped && looks.get() > 1
                },
            )
        };
        let receipt = json!({"published": true, "loop": "alpha", "path": destination(home)});
        assert_eq!(
            deliver(&receipt, "published", false).expect("confirmed"),
            json!({"expires_unix": expires_unix, "refresh_due_unix": expires_unix - 600,
                "refreshed": false})
        );
        for (field, value) in [
            ("published", json!(false)),
            ("loop", json!("beta")),
            ("path", json!(r"D:\loops\beta\private\.codex\auth.json")),
        ] {
            let mut other = receipt.clone();
            other[field] = value;
            assert_eq!(
                refusal(deliver(&other, "published", false)).detail,
                "receiver report unconfirmed",
                "{field}"
            );
        }
        // Without a match the stand-in ends with status 1.
        assert_eq!(
            refusal(deliver(&receipt, "absent", false)).detail,
            "receiver refused"
        );
        let error = refusal(deliver(&receipt, "published", true));
        assert_eq!(
            (error.kind, &*error.detail),
            ("credential-door-timeout", "cancelled")
        );
    }

    /// The program is absent, so an attempt to start it shows as `spawn`.
    ///
    /// ´test:unit:windows-door-publication-starts-nothing-too-late-or-too-large´
    #[test]
    fn windows_door_publication_starts_nothing_too_late_or_too_large() {
        let root = tempfile::tempdir().expect("fixture");
        for (size, limit, stopped, kind, detail) in [
            (1, LIMIT, false, "credential-door-publication", "spawn"),
            (
                65_537,
                LIMIT,
                false,
                "credential-door-publication",
                "projection exceeds limit",
            ),
            (
                1,
                Duration::ZERO,
                false,
                "credential-door-timeout",
                "publication time exhausted",
            ),
            (
                1,
                LIMIT,
                true,
                "credential-door-timeout",
                "publication time exhausted",
            ),
        ] {
            let command = receiver_command(
                root.path(),
                "alpha",
                &root.path().join("absent.exe"),
                Path::new("unused"),
                root.path(),
                limit,
            );
            let authority = DoorAuthority {
                bytes: vec![b'x'; size],
                expires_unix: u64::MAX,
                refresh_due_unix: 0,
                refreshed: false,
            };
            let error = refusal(super::deliver(
                command,
                &authority,
                "alpha",
                root.path(),
                Instant::now() + limit,
                &|| stopped,
            ));
            assert_eq!((error.kind, &*error.detail), (kind, detail));
        }
    }

    /// ´test:unit:windows-door-receiver-command-carries-no-content´
    #[test]
    fn windows_door_receiver_command_carries_no_content() {
        let command = receiver_command(
            Path::new(r"D:\owner"),
            "alpha",
            Path::new(r"D:\tools\superloop.exe"),
            Path::new(r"D:\tools\superloop-lane.exe"),
            Path::new(r"D:\loops\alpha\private"),
            Duration::from_millis(1500),
        );
        assert_eq!(
            command.arguments,
            [
                "enter",
                "alpha",
                "--",
                r"D:\tools\superloop-lane.exe",
                "_door-sign-in",
                "alpha",
                r"D:\loops\alpha\private",
                "1500",
            ]
        );
        assert!(command.environment.iter().all(|(name, _)| {
            ["USERPROFILE", "SystemRoot", "ProgramFiles"]
                .iter()
                .any(|known| name == known)
        }));
    }
}
