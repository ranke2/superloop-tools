//! Unselected helper-shaped hook dispatch. Installed argv never reaches this entry.

use std::fmt::{self, Write as _};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read as _;
use std::time::{Duration, Instant};

use request_core::Error;
use request_core::serial::{NestedSchemas, PreparedTotals};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{Journal, ReviewJournal, RootShape, RoutedJournal, Scope};
use crate::hook::{
    ApprovalRequest, EscalationRecord, EscalationSink, HookWireApproval, HookWireRecord,
};
use crate::role::Registry;
use crate::role::{CallerRole, HeldDirectory, RegistryEntry};

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case", deny_unknown_fields)]
enum HookCommand {
    File {
        schema: u64,
        operation_id: String,
        record: HookWireRecord,
    },
    Use {
        schema: u64,
        operation_id: String,
        approval: HookWireApproval,
        verdict: HookWireRecord,
    },
    Audit {
        schema: u64,
        operation_id: String,
        approval: HookWireApproval,
        verdict: HookWireRecord,
    },
}

impl HookCommand {
    const fn name(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Use { .. } => "use",
            Self::Audit { .. } => "audit",
        }
    }

    fn identity(&self) -> &str {
        match self {
            Self::File { operation_id, .. }
            | Self::Use { operation_id, .. }
            | Self::Audit { operation_id, .. } => operation_id,
        }
    }

    const fn schema(&self) -> u64 {
        match self {
            Self::File { schema, .. } | Self::Use { schema, .. } | Self::Audit { schema, .. } => {
                *schema
            }
        }
    }
}

/// A checked helper answer. Unknown durability is distinct from a refusal.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AddressedHookReply {
    /// The named operation completed with this answer.
    Applied {
        /// Command echoed from the checked request.
        command: String,
        /// Operation identity echoed from the checked request.
        operation_id: String,
        /// Digest of the exact helper question bytes.
        question_digest: String,
        /// Saved or fresh owner answer.
        value: Value,
    },
    /// No operation was committed.
    Refused {
        /// Named refusal class.
        kind: String,
        /// Escaped by JSON encoding at the process boundary.
        detail: String,
    },
    /// The commit may have happened; the hook must refuse and must not retry.
    Unknown {
        /// Human-readable recovery instruction.
        detail: String,
    },
    /// A prior attempt for this call consumed the named approval.
    UsedEarlier {
        /// Checked command echo.
        command: String,
        /// Checked operation echo.
        operation_id: String,
        /// Digest of the exact helper question bytes.
        question_digest: String,
        /// Event consumed by another attempt for this call.
        event_id: String,
    },
}

/// A helper transport failure before a checked complete answer arrives.
#[derive(Clone, Copy, Debug)]
pub enum HookTransportError {
    /// No answer bytes arrived.
    NoAnswer,
    /// An incomplete answer arrived.
    PartialAnswer,
    /// The answer came from a different command or operation.
    WrongAnswer,
    /// The helper ended without a complete answer.
    ExitedEarly,
    /// Executable custody could not be authenticated.
    WrongHelper,
    /// The hook's deadline elapsed.
    Deadline,
}

impl HookTransportError {
    const fn description(self) -> &'static str {
        match self {
            Self::NoAnswer => "helper gave no answer",
            Self::PartialAnswer => "helper gave an incomplete answer",
            Self::WrongAnswer => "helper answered another operation",
            Self::ExitedEarly => "helper ended before answering",
            Self::WrongHelper => "helper custody could not be verified",
            Self::Deadline => "hook deadline expired",
        }
    }
}

/// A refusal or an unknown outcome that cannot be treated as permission.
#[derive(Clone, Debug)]
pub struct AddressedHookFailure {
    detail: String,
    may_have_used_approval: bool,
}

impl AddressedHookFailure {
    /// Whether a lost answer may have followed approval consumption.
    #[must_use]
    pub const fn may_have_used_approval(&self) -> bool {
        self.may_have_used_approval
    }
}

impl fmt::Display for AddressedHookFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for AddressedHookFailure {}

fn question_digest(bytes: &[u8]) -> String {
    request_core::request_id(bytes)
}

/// Test-selectable sink over one helper-shaped byte transport.
///
/// The installed hook constructs `RoutedJournal` directly and never selects
/// this wrapper. Activation conditions are in
/// (`[TOOLS-prob:permissiontriage:activate-addressed-hook]`).
pub struct AddressedHookSink<F> {
    routed: RoutedJournal,
    transport: F,
    failure: Option<AddressedHookFailure>,
    due: Instant,
}

impl<F> AddressedHookSink<F> {
    /// Prepare a sink without altering installed hook selection.
    pub fn new(routed: RoutedJournal, transport: F) -> Self {
        Self {
            routed,
            transport,
            failure: None,
            due: Instant::now(),
        }
    }
}

/// Unpredictable bytes from the kernel's random device.
#[cfg(unix)]
fn fresh_identity() -> Option<[u8; 16]> {
    let mut random = [0_u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .ok()?;
    Some(random)
}

/// Unpredictable bytes from the host's preferred generator.
#[cfg(windows)]
fn fresh_identity() -> Option<[u8; 16]> {
    superloop_cli_common::platform::process::random_bytes().ok()
}

fn operation_id(
    action: &str,
    scope: &str,
    tool_use_id: Option<&str>,
    digest: Option<&str>,
) -> Result<String, AddressedHookFailure> {
    let mut hash = Sha256::new();
    for field in [
        action,
        scope,
        tool_use_id.unwrap_or(""),
        digest.unwrap_or(""),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    if tool_use_id.is_none() {
        let random = fresh_identity().ok_or_else(|| AddressedHookFailure {
            detail: "fresh operation identity unavailable; ask again".to_owned(),
            may_have_used_approval: false,
        })?;
        hash.update(random);
    }
    let digest = hash.finalize();
    let mut identity = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        write!(&mut identity, "{byte:02x}").map_err(|_| AddressedHookFailure {
            detail: "operation identity encoding failed".to_owned(),
            may_have_used_approval: false,
        })?;
    }
    Ok(identity)
}

const fn uncertain_note(may_have_used_approval: bool) -> &'static str {
    if may_have_used_approval {
        "approval may have been used"
    } else {
        "no approval was requested"
    }
}

impl<F> AddressedHookSink<F>
where
    F: FnMut(&[u8], Instant, usize) -> Result<Vec<u8>, HookTransportError>,
{
    fn send(
        &mut self,
        command: &str,
        operation_id: &str,
        input: &Value,
        may_have_used_approval: bool,
    ) -> Result<Value, AddressedHookFailure> {
        if Instant::now() >= self.due {
            return Err(AddressedHookFailure {
                detail: "hook deadline expired before helper dispatch; no approval was requested; ask again".to_owned(),
                may_have_used_approval: false,
            });
        }
        let bytes = serde_json::to_vec(input).map_err(|_| AddressedHookFailure {
            detail: "helper request could not be encoded; ask again".to_owned(),
            may_have_used_approval: false,
        })?;
        let expected_digest = question_digest(&bytes);
        let response = (self.transport)(
            &bytes,
            self.due,
            usize::try_from(request_core::OWNER_INPUT_CAP).unwrap_or(usize::MAX),
        )
        .map_err(|error| AddressedHookFailure {
            detail: format!(
                "{}; {}; ask again after inspecting the request",
                error.description(),
                uncertain_note(may_have_used_approval)
            ),
            may_have_used_approval,
        })?;
        if response.len() as u64 > request_core::OWNER_INPUT_CAP {
            return Err(AddressedHookFailure {
                detail: format!(
                    "helper answer exceeds its limit; {}; inspect the request and ask again",
                    uncertain_note(may_have_used_approval)
                ),
                may_have_used_approval,
            });
        }
        let reply: AddressedHookReply =
            serde_json::from_slice(&response).map_err(|_| AddressedHookFailure {
                detail: format!(
                    "helper answer is incomplete or invalid; {}; inspect the request and ask again",
                    uncertain_note(may_have_used_approval)
                ),
                may_have_used_approval,
            })?;
        if matches!(reply, AddressedHookReply::Applied { .. }) && Instant::now() >= self.due {
            return Err(AddressedHookFailure {
                detail: format!(
                    "hook deadline expired; {}; inspect the request and ask again",
                    uncertain_note(may_have_used_approval)
                ),
                may_have_used_approval,
            });
        }
        match reply {
            AddressedHookReply::Applied {
                command: answered,
                operation_id: answered_id,
                question_digest: answered_digest,
                value,
            } if answered == command
                && answered_id == operation_id
                && answered_digest == expected_digest =>
            {
                Ok(value)
            }
            AddressedHookReply::UsedEarlier {
                command: answered,
                operation_id: answered_id,
                question_digest: answered_digest,
                event_id,
            } if answered == command
                && answered_id == operation_id
                && answered_digest == expected_digest
                && command == "use" =>
            {
                Err(AddressedHookFailure {
                    detail: format!(
                        "approval was used by another attempt for this call: event {event_id}, operation {operation_id}; inspect that operation before asking again"
                    ),
                    may_have_used_approval: true,
                })
            }
            AddressedHookReply::Applied { .. } | AddressedHookReply::UsedEarlier { .. } => {
                Err(AddressedHookFailure {
                    detail: format!(
                        "helper answered another operation; {}; inspect the request and ask again",
                        uncertain_note(may_have_used_approval)
                    ),
                    may_have_used_approval,
                })
            }
            AddressedHookReply::Refused { kind, detail } => Err(AddressedHookFailure {
                detail: format!("{kind}: {detail}; ask again after correcting the refusal"),
                may_have_used_approval: false,
            }),
            AddressedHookReply::Unknown { .. } => Err(AddressedHookFailure {
                detail: format!(
                    "commit outcome unknown; {}; inspect the request and ask again",
                    uncertain_note(may_have_used_approval)
                ),
                may_have_used_approval,
            }),
        }
    }
}

impl<F> EscalationSink for AddressedHookSink<F>
where
    F: FnMut(&[u8], Instant, usize) -> Result<Vec<u8>, HookTransportError>,
{
    type Error = AddressedHookFailure;

    fn configure(&mut self, registry: Option<&Registry>, role: &CallerRole) -> bool {
        self.routed.configure(registry, role)
    }

    fn configuration_error(&self) -> Option<&str> {
        self.routed.configuration_error()
    }

    fn classifier_root(&self) -> Option<HeldDirectory> {
        self.routed.classifier_root()
    }

    fn destination(&self, scope: Scope) -> Option<&'static str> {
        self.routed.destination(scope)
    }

    fn record_failure_detail(&self, _scope: Scope) -> Option<&str> {
        self.failure.as_ref().map(|failure| failure.detail.as_str())
    }

    fn approval_failure_detail(&self) -> Option<&str> {
        self.failure.as_ref().map(|failure| failure.detail.as_str())
    }

    fn reader_is_estate_owner(&self) -> bool {
        self.routed.reader_is_estate_owner()
    }

    fn reader_is_worker(&self) -> bool {
        self.routed.reader_is_worker()
    }

    fn set_lock_budget(&mut self, remaining: Duration) {
        self.due = Instant::now() + remaining;
        self.routed.set_lock_budget(remaining);
    }

    fn record(&mut self, record: &EscalationRecord) -> Result<(), Self::Error> {
        self.failure = None;
        let result = if record.classification() == Some("suspicious") {
            if record.scope() == "loop" {
                let id = operation_id(
                    "file",
                    record.scope(),
                    record.tool_use_id(),
                    record.request_digest(),
                )?;
                let source =
                    super::escalation_value(record).map_err(|error| AddressedHookFailure {
                        detail: error.to_string(),
                        may_have_used_approval: false,
                    })?;
                let input = json!({"schema":1,"command":"file","operation_id":id,"record":source});
                self.send("file", &id, &input, false).map(|_| ())
            } else {
                Err(AddressedHookFailure {
                    detail: "estate escalation has no addressed owner; ask again through the installed route".to_owned(),
                    may_have_used_approval: false,
                })
            }
        } else {
            let journal = if record.scope() == "loop" {
                self.routed.loop_journal.as_ref()
            } else {
                self.routed.estate_journal.as_ref()
            }
            .ok_or_else(|| AddressedHookFailure {
                detail: "registered verdict destination absent".to_owned(),
                may_have_used_approval: false,
            })?;
            journal
                .append_addressed_verdict(record)
                .map_err(|error| AddressedHookFailure {
                    detail: error.to_string(),
                    may_have_used_approval: false,
                })
        };
        self.failure = result.as_ref().err().cloned();
        result
    }

    fn consume_approval(
        &mut self,
        request: &ApprovalRequest<'_>,
    ) -> Result<Option<String>, Self::Error> {
        self.failure = None;
        let command = if request.mode() == crate::hook::Mode::Audit {
            "audit"
        } else {
            "use"
        };
        let id = operation_id(
            command,
            "loop",
            Some(request.tool_use_id()),
            Some(request.request_digest()),
        )?;
        let verdict =
            super::escalation_value(request.verdict()).map_err(|error| AddressedHookFailure {
                detail: error.to_string(),
                may_have_used_approval: false,
            })?;
        let input = json!({"schema":1,"command":command,"operation_id":id,
            "approval":HookWireApproval::from_request(request),"verdict":verdict});
        let result = self.send(command, &id, &input, command == "use").and_then(|value| {
            if value.is_null() {
                Ok(None)
            } else {
                value.as_str().map(|value| Some(value.to_owned())).ok_or_else(|| {
                    AddressedHookFailure {
                        detail: format!("helper approval answer has the wrong type; {}; inspect the request and ask again", uncertain_note(command == "use")),
                        may_have_used_approval: command == "use",
                    }
                })
            }
        });
        self.failure = result.as_ref().err().cloned();
        result
    }
}

fn refusal(error: Error) -> AddressedHookReply {
    if error.class == "request-store-commit-uncertain" {
        return AddressedHookReply::Unknown {
            detail: "commit outcome unknown; inspect the operation outcome and ask again"
                .to_owned(),
        };
    }
    AddressedHookReply::Refused {
        kind: error.class.to_owned(),
        detail: error.detail,
    }
}

/// Dispatch one closed hook document under the helper's checked custody.
///
/// The permission owner applies its existing addressed transitions. The
/// installed helper argument router cannot reach this library entry.
/// Activation conditions are in
/// (`[TOOLS-prob:permissiontriage:activate-addressed-hook]`).
///
/// # Errors
/// Every refusal is returned as a typed answer, including uncertain commit.
#[allow(clippy::too_many_arguments)] // The helper identity, caller and admission are separate facts.
pub fn dispatch_addressed_hook(
    helper_entry: &RegistryEntry,
    caller: &CallerRole,
    nested: &dyn NestedSchemas,
    input: &[u8],
    due: Instant,
    admit: impl FnOnce(&PreparedTotals) -> Result<(), Error>,
) -> AddressedHookReply {
    if input.len() as u64 > request_core::OWNER_INPUT_CAP {
        return refusal(Error::new("request-store-schema", "hook document size"));
    }
    let command: HookCommand = match serde_json::from_slice(input) {
        Ok(command) => command,
        Err(_) => return refusal(Error::new("request-store-schema", "hook document fields")),
    };
    if command.schema() != 1 {
        return refusal(Error::new("request-store-schema", "hook document schema"));
    }
    let command_name = command.name().to_owned();
    let operation_id = command.identity().to_owned();
    let question_digest = question_digest(input);
    let result = (|| {
        // This descriptor and effective-owner check is made by the helper, not
        // inferred from the hook caller or the operation's saved replay.
        let root = helper_entry
            .state_root()
            .ok_or_else(|| Error::new("requests-authority", "helper root absent"))?;
        let descriptor = helper_entry
            .validated_state_root()
            .map_err(|error| Error::new("requests-authority", error.to_string()))?;
        let journal =
            Journal::from_registered_descriptor(descriptor, root, Scope::Loop, RootShape::Private)
                .map_err(|error| Error::new("requests-authority", error.to_string()))?;
        let review = ReviewJournal { journal };
        match command {
            HookCommand::File {
                operation_id,
                record,
                ..
            } => {
                let record = record
                    .checked()
                    .map_err(|detail| Error::new("request-store-schema", detail))?;
                review.addressed_file_escalation(caller, nested, &record, &operation_id, due, admit)
            }
            HookCommand::Use {
                operation_id,
                approval,
                verdict,
                ..
            } => {
                let verdict = verdict
                    .checked()
                    .map_err(|detail| Error::new("request-store-schema", detail))?;
                let request = approval
                    .checked(caller, &verdict)
                    .map_err(|detail| Error::new("request-store-schema", detail))?;
                review
                    .addressed_consume_approval(&request, nested, &operation_id, due, admit)
                    .map(|found| found.map_or(Value::Null, Value::String))
            }
            HookCommand::Audit {
                approval, verdict, ..
            } => {
                let verdict = verdict
                    .checked()
                    .map_err(|detail| Error::new("request-store-schema", detail))?;
                let request = approval
                    .checked(caller, &verdict)
                    .map_err(|detail| Error::new("request-store-schema", detail))?;
                review
                    .addressed_audit_approval(&request, nested, due)
                    .map(|found| found.map_or(Value::Null, Value::String))
            }
        }
    })();
    match result {
        Ok(value) => AddressedHookReply::Applied {
            command: command_name,
            operation_id,
            question_digest,
            value,
        },
        Err(error) if error.class == "approval-used-earlier" => AddressedHookReply::UsedEarlier {
            command: command_name,
            operation_id,
            question_digest,
            event_id: error.detail,
        },
        Err(error) => refusal(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ´test:unit:windows-calls-without-an-identity-get-distinct-operations´
    #[cfg(windows)]
    #[test]
    fn windows_calls_without_an_identity_get_distinct_operations() {
        let id = |call| operation_id("file", "loop", call, None).expect("operation identity");
        assert_eq!(id(Some("use")), id(Some("use")));
        assert_ne!(id(None), id(None));
    }

    /// ´test:unit:addressed-hook-refuses-every-uncertain-helper-answer´
    #[test]
    fn addressed_hook_refuses_every_uncertain_helper_answer() {
        let input = json!({"schema":1});
        let digest = question_digest(&serde_json::to_vec(&input).expect("test question"));
        for (error, name) in [
            (HookTransportError::NoAnswer, "no answer"),
            (HookTransportError::PartialAnswer, "incomplete answer"),
            (HookTransportError::ExitedEarly, "ended before answering"),
            (
                HookTransportError::WrongHelper,
                "custody could not be verified",
            ),
            (HookTransportError::Deadline, "deadline expired"),
        ] {
            let mut sink =
                AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                    Err::<Vec<u8>, _>(error)
                });
            sink.due = Instant::now() + Duration::from_secs(30);
            let failure = sink
                .send("use", &"f".repeat(32), &input, true)
                .expect_err("uncertain transport cannot grant approval");
            assert!(failure.may_have_used_approval(), "{name}");
            assert!(failure.detail.contains(name), "{}", failure.detail);
            assert!(failure.detail.contains("ask again"), "{}", failure.detail);
        }
        for bytes in [Vec::new(), b"{".to_vec()] {
            let mut sink =
                AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                    Ok::<_, HookTransportError>(bytes.clone())
                });
            sink.due = Instant::now() + Duration::from_secs(30);
            assert!(sink.send("use", &"f".repeat(32), &input, true).is_err());
        }
        let wrong = serde_json::to_vec(&AddressedHookReply::Applied {
            command: "use".to_owned(),
            operation_id: "a".repeat(32),
            question_digest: digest.clone(),
            value: Value::String("event-one".to_owned()),
        })
        .expect("typed wrong answer");
        let mut sink =
            AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                Ok::<_, HookTransportError>(wrong.clone())
            });
        sink.due = Instant::now() + Duration::from_secs(30);
        let failure = sink
            .send("use", &"f".repeat(32), &input, true)
            .expect_err("another operation cannot grant approval");
        assert!(failure.detail.contains("another operation"));
        let wrong_command = serde_json::to_vec(&AddressedHookReply::Applied {
            command: "audit".to_owned(),
            operation_id: "f".repeat(32),
            question_digest: digest,
            value: Value::String("event-one".to_owned()),
        })
        .expect("typed wrong command");
        let mut sink =
            AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                Ok::<_, HookTransportError>(wrong_command.clone())
            });
        sink.due = Instant::now() + Duration::from_secs(30);
        assert!(sink.send("use", &"f".repeat(32), &input, true).is_err());
        let wrong_digest = serde_json::to_vec(&AddressedHookReply::Applied {
            command: "use".to_owned(),
            operation_id: "f".repeat(32),
            question_digest: "0".repeat(64),
            value: Value::String("event-one".to_owned()),
        })
        .expect("typed wrong digest");
        let mut sink =
            AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                Ok::<_, HookTransportError>(wrong_digest.clone())
            });
        sink.due = Instant::now() + Duration::from_secs(30);
        assert!(sink.send("use", &"f".repeat(32), &input, true).is_err());
        let mut sink = AddressedHookSink::new(
            RoutedJournal::from_environment(),
            |_: &[u8], _, _| -> Result<Vec<u8>, HookTransportError> {
                panic!("expired hook cannot dispatch to helper");
            },
        );
        sink.due = Instant::now();
        let failure = sink
            .send("use", &"f".repeat(32), &input, true)
            .expect_err("expired hook cannot grant approval");
        assert!(!failure.may_have_used_approval());
    }

    /// ´test:unit:addressed-nonconsuming-uncertainty-names-no-approval-use´
    #[test]
    fn addressed_nonconsuming_uncertainty_names_no_approval_use() {
        let input = json!({"schema":1});
        for command in ["file", "audit"] {
            let mut sink =
                AddressedHookSink::new(RoutedJournal::from_environment(), |_: &[u8], _, _| {
                    Ok::<_, HookTransportError>(b"{".to_vec())
                });
            sink.due = Instant::now() + Duration::from_secs(30);
            let failure = sink
                .send(command, &"f".repeat(32), &input, false)
                .expect_err("invalid helper reply cannot grant permission");
            assert!(!failure.may_have_used_approval());
            assert!(failure.detail.contains("no approval was requested"));
            assert!(!failure.detail.contains("approval may have been used"));
        }
    }

    /// ´test:unit:addressed-transport-receives-bound-and-late-answer-refuses´
    #[test]
    fn addressed_transport_receives_bound_and_late_answer_refuses() {
        let operation = "f".repeat(32);
        let input = json!({"schema":1});
        let answer = serde_json::to_vec(&AddressedHookReply::Applied {
            command: "use".to_owned(),
            operation_id: operation.clone(),
            question_digest: question_digest(&serde_json::to_vec(&input).expect("test question")),
            value: Value::String("event-one".to_owned()),
        })
        .expect("typed answer");
        let mut sink = AddressedHookSink::new(
            RoutedJournal::from_environment(),
            |_: &[u8], due: Instant, cap: usize| {
                assert_eq!(cap as u64, request_core::OWNER_INPUT_CAP);
                assert!(due > Instant::now());
                std::thread::sleep(
                    due.saturating_duration_since(Instant::now()) + Duration::from_millis(20),
                );
                Ok::<_, HookTransportError>(answer.clone())
            },
        );
        sink.due = Instant::now() + Duration::from_secs(1);
        let failure = sink
            .send("use", &operation, &input, true)
            .expect_err("blocked transport's late answer cannot allow");
        assert!(failure.may_have_used_approval());
        assert!(failure.detail.contains("deadline expired"));
    }
}
