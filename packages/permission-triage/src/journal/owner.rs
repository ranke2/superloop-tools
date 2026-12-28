//! The custody owner's two-phase request protocol. Preview is pure; commit
//! compares its complete preimage while holding the permission journal lock.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use execute_command::door_record::{DoorDecision, DoorProjection, DoorRecord};
use request_core::serial::{ApprovalStep, ApprovalVisit, CheckedRequest, Mutation};
use request_core::serial::{
    DomainValue, Field, Key, KeyPrefix, KindSchemas, NestedSchemas, PermissionEscalation,
    PermissionFollowup, PermissionFollowupKind, ReadOpened, Table,
};
use request_core::{Collection, Error, Request, transaction::Transaction};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{CallerRole, Journal, Scope};
use crate::requests::{AddressedQuery, SNAPSHOT_SCHEMA, failure, kinds};

mod contribution;
mod service;
mod stage;
pub use stage::OwnerStage;

/// Keep permission-event meaning with the journal owner while another domain
/// supplies validation for its own nested request values.
struct PermissionEvidence<'a> {
    nested: &'a dyn NestedSchemas,
}

impl NestedSchemas for PermissionEvidence<'_> {
    fn kind(&self, name: &str) -> Option<bool> {
        self.nested.kind(name)
    }

    fn valid(&self, domain: DomainValue<'_>, value: &Value) -> bool {
        if matches!(domain, DomainValue::PermissionJournal) {
            value
                .as_object()
                .is_some_and(|object| super::validate_record(object).is_ok())
        } else {
            self.nested.valid(domain, value)
        }
    }

    fn body(&self, kind: &str, body: &Value) -> bool {
        self.nested.body(kind, body)
    }

    fn answer(&self, kind: &str, body: &Value, answer: &Value) -> bool {
        self.nested.answer(kind, body, answer)
    }

    fn door_class(&self, kind: &str, body: &Value) -> Option<String> {
        self.nested.door_class(kind, body)
    }

    fn permission_escalation(
        &self,
        journal: &Value,
    ) -> Result<Option<PermissionEscalation>, Error> {
        let object = journal
            .as_object()
            .ok_or_else(|| Error::new("request-store-schema", "permission journal object"))?;
        super::validate_record(object)
            .map_err(|error| Error::new("request-store-schema", error.to_string()))?;
        if journal["event"] != "escalated" {
            return Ok(None);
        }
        let event_id = journal["event_id"]
            .as_str()
            .ok_or_else(|| Error::new("request-store-schema", "escalation event identity"))?;
        Ok(Some(PermissionEscalation {
            event_id: event_id.to_owned(),
            canonical_request_id: request_core::request_id(event_id.as_bytes()),
        }))
    }

    fn permission_followup(&self, journal: &Value) -> Result<Option<PermissionFollowup>, Error> {
        let object = journal
            .as_object()
            .ok_or_else(|| Error::new("request-store-schema", "permission journal object"))?;
        super::validate_record(object)
            .map_err(|error| Error::new("request-store-schema", error.to_string()))?;
        let kind = match journal["event"].as_str() {
            Some("disposition") => PermissionFollowupKind::Disposition {
                eligible: journal["outcome"] == "adjudicated-approved"
                    && journal["adjudicator_role"] == "orchestrator"
                    && journal["source_scope"] == "loop",
            },
            Some("approval-consumed") => PermissionFollowupKind::Consumption,
            _ => return Ok(None),
        };
        let event_id = journal["event_id"]
            .as_str()
            .ok_or_else(|| Error::new("request-store-schema", "followup event identity"))?;
        Ok(Some(PermissionFollowup {
            event_id: event_id.to_owned(),
            canonical_request_id: request_core::request_id(event_id.as_bytes()),
            kind,
        }))
    }

    fn permission_correlates(
        &self,
        source: &Value,
        disposition: &Value,
        consumption: Option<&Value>,
    ) -> Result<(), Error> {
        let (Some(source), Some(disposition)) = (source.as_object(), disposition.as_object())
        else {
            return Err(Error::new(
                "request-store-schema",
                "permission correlation objects",
            ));
        };
        if !super::disposition_matches_source(disposition, source) {
            return Err(Error::new(
                "requests-permission",
                "approval disposition correlation mismatch",
            ));
        }
        if let Some(consumption) = consumption {
            let consumption = consumption
                .as_object()
                .ok_or_else(|| Error::new("request-store-schema", "approval consumption object"))?;
            if !super::consumption_matches_source(consumption, source) {
                return Err(Error::new(
                    "requests-permission",
                    "approval consumption correlation mismatch",
                ));
            }
        }
        Ok(())
    }
}

fn addressed_cursor(key: &Key) -> Result<String, Error> {
    let mut text = String::new();
    for byte in key.encode() {
        write!(&mut text, "{byte:02x}").map_err(failure)?;
    }
    Ok(text)
}

fn addressed_after(cursor: Option<String>, prefix: &KeyPrefix) -> Result<Option<Key>, Error> {
    cursor
        .map(|cursor| {
            let (pairs, remainder) = cursor.as_bytes().as_chunks::<2>();
            if !remainder.is_empty() {
                return Err(failure("addressed continuation"));
            }
            let bytes = pairs
                .iter()
                .map(|pair| {
                    let pair = std::str::from_utf8(pair).map_err(failure)?;
                    u8::from_str_radix(pair, 16).map_err(failure)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let key = Key::decode(prefix.table(), &bytes)
                .map_err(|_| failure("addressed continuation"))?;
            let (lower, upper) = prefix.bounds();
            if bytes < lower || bytes >= upper {
                return Err(failure("addressed continuation outside selection"));
            }
            Ok(key)
        })
        .transpose()
}

fn addressed_record(row: &request_core::serial::CheckedRequest) -> Value {
    json!({"current":row.current,"body":row.body,"service_result":row.service_result})
}

/// Answer a closed addressed question from one checked store. Only the
/// permission owner supplies the registered root and the existing domain
/// validators; a requester cannot choose validators to widen a read.
///
/// # Errors
/// Refuses a malformed selector, unavailable or damaged selected state, or an
/// invalid nested domain value. A page never claims complete selection when it
/// carries a continuation.
pub fn addressed_answer(
    read: &ReadOpened,
    nested: &dyn NestedSchemas,
    input: &[u8],
    due: Instant,
) -> Result<Value, Error> {
    let query = crate::requests::parse_addressed_query(input)?;
    let kinds = kinds();
    match query {
        AddressedQuery::Rows { ids } => read.with_scope(due, |scope| {
            let rows = ids
                .iter()
                .map(|id| {
                    let row = scope
                        .request(id, &kinds, nested)?
                        .as_ref()
                        .map(addressed_record);
                    Ok::<_, Error>(json!({"id":id,"record":row}))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!({"schema":1,"query":"rows","rows":rows}))
        }),
        AddressedQuery::Pending { cursor } => {
            let prefix = KeyPrefix::new(Table::Pending, vec![])?;
            let after = addressed_after(cursor, &prefix)?;
            let page = read.index_page(&prefix, after.as_ref(), &kinds, nested, due)?;
            let rows: Vec<_> = page
                .members
                .into_iter()
                .map(|member| addressed_record(&member.request))
                .collect();
            let complete = page.continuation.is_none();
            Ok(
                json!({"schema":1,"query":"pending","rows":rows,"complete":complete,
                "cursor":page.continuation.as_ref().map(addressed_cursor).transpose()?}),
            )
        }
        AddressedQuery::RunRows { run, cursor } => {
            let prefix = KeyPrefix::new(Table::RunMembers, vec![Field::String(run)])?;
            let after = addressed_after(cursor, &prefix)?;
            let page = read.index_page(&prefix, after.as_ref(), &kinds, nested, due)?;
            let rows: Vec<_> = page
                .members
                .into_iter()
                .map(|member| addressed_record(&member.request))
                .collect();
            let complete = page.continuation.is_none();
            Ok(
                json!({"schema":1,"query":"run-rows","rows":rows,"complete":complete,
                "cursor":page.continuation.as_ref().map(addressed_cursor).transpose()?}),
            )
        }
        AddressedQuery::History { id, cursor } => {
            let prefix = KeyPrefix::new(Table::History, vec![Field::String(id.clone())])?;
            let after = addressed_after(cursor, &prefix)?;
            if let Some(key) = after.as_ref() {
                let domains = KindSchemas::new(&kinds, nested);
                let exists = read.with_scope(due, |scope| scope.row(key, &domains))?;
                if exists.is_none() {
                    return Err(failure("addressed history continuation absent"));
                }
            }
            let page = read.history_page(&id, after.as_ref(), &kinds, nested, due)?;
            let complete = page.continuation.is_none();
            Ok(
                json!({"schema":1,"query":"history","id":id,"events":page.events,
                "complete":complete,"cursor":page.continuation.as_ref().map(addressed_cursor).transpose()?}),
            )
        }
        AddressedQuery::Operation { operation_id } => read.with_scope(due, |scope| {
            let key = Key::new(Table::Operations, vec![Field::String(operation_id.clone())])?;
            let domains = KindSchemas::new(&kinds, nested);
            let outcome = scope.row(&key, &domains)?;
            Ok(
                json!({"schema":1,"query":"operation","operation_id":operation_id,
                "outcome":outcome}),
            )
        }),
    }
}

// Rehydrate only the checked current row and its latest review. Earlier history
// remains in the engine and is never needed for a current-state transition.
fn checked_request(row: &CheckedRequest) -> Result<Request, Error> {
    let mut current = row
        .current
        .as_object()
        .cloned()
        .ok_or_else(|| failure("checked current shape"))?;
    current.remove("history_tip");
    current.remove("logical_bytes");
    current.insert("body".to_owned(), row.body.clone());
    current.insert(
        "service_result".to_owned(),
        row.service_result.clone().unwrap_or(Value::Null),
    );
    let history = if current.get("review").is_some_and(Value::is_null) {
        Vec::new()
    } else {
        vec![
            current
                .get("review")
                .cloned()
                .ok_or_else(|| failure("checked review absent"))?,
        ]
    };
    current.insert("review_history".to_owned(), Value::Array(history));
    let request: Request = serde_json::from_value(Value::Object(current)).map_err(failure)?;
    request.validate(&kinds())?;
    Ok(request)
}

// Review and adjudication still return the complete common Request result.
// Rebuild only this named request's review list for that explicit answer;
// transitions above use the checked current row and its latest review only.
fn complete_request_result(
    write: &Mutation<'_>,
    next: &Request,
    ordinal: u64,
) -> Result<Value, Error> {
    let mut complete = next.clone();
    complete.review_history.clear();
    for index in 0..=ordinal {
        let key = Key::new(
            Table::History,
            vec![Field::String(next.id.clone()), Field::Unsigned(index)],
        )?;
        let event = write
            .checked_row(&key)?
            .ok_or_else(|| Error::new("request-store-integrity", "named result history absent"))?;
        let review_value = event
            .pointer("/current/review")
            .ok_or_else(|| Error::new("request-store-integrity", "named result review absent"))?;
        if !review_value.is_null() {
            let review: request_core::Review =
                serde_json::from_value(review_value.clone()).map_err(failure)?;
            if complete.review_history.last() != Some(&review) {
                complete.review_history.push(review);
            }
        }
    }
    if complete.review_history.last() != next.review.as_ref() {
        return Err(Error::new(
            "request-store-integrity",
            "named result review differs from current request",
        ));
    }
    complete.validate(&kinds())?;
    serde_json::to_value(complete).map_err(failure)
}

fn stage_run_summary(
    write: &mut Mutation<'_>,
    next: &Request,
    old: Option<&Request>,
) -> Result<(), Error> {
    let run_key = Key::new(Table::Runs, vec![Field::String(next.run.clone())])?;
    let prior_run = write.checked_row(&run_key)?;
    let mut run = prior_run.clone().unwrap_or_else(|| {
        json!({"state":"live","custody":format!(".launch-{}",next.run),
            "live":0,"pending":0,"corrections":0,"unpublished":0,"logical_bytes":0})
    });
    let live_delta = u64::from(old.is_none());
    let old_pending = old.is_some_and(|row| row.state.pending());
    let pending_delta = i64::from(next.state.pending()) - i64::from(old_pending);
    let live = run
        .get("live")
        .and_then(Value::as_u64)
        .and_then(|live| live.checked_add(live_delta))
        .ok_or_else(|| failure("run live count overflow"))?;
    let pending = run
        .get("pending")
        .and_then(Value::as_u64)
        .and_then(|pending| pending.checked_add_signed(pending_delta))
        .ok_or_else(|| failure("run pending count overflow"))?;
    let fields = run
        .as_object_mut()
        .ok_or_else(|| failure("run summary shape"))?;
    fields.insert("live".to_owned(), Value::from(live));
    fields.insert("pending".to_owned(), Value::from(pending));
    write.set_run(&next.run, prior_run.as_ref(), &run)
}

/// Keep a gateway proposal's selected membership with its current state.
///
/// # Errors
/// Refuses a missing gateway identity or an invalid membership change.
fn stage_gateway_membership(
    write: &mut Mutation<'_>,
    old: Option<&Request>,
    next: &Request,
) -> Result<(), Error> {
    if next.kind != "gateway-proposal" {
        return Ok(());
    }
    let loop_name = next
        .body
        .get("loop_name")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new("request-store-schema", "gateway loop name"))?;
    let gateway_id = next
        .body
        .get("gateway_id")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new("request-store-schema", "gateway identity"))?;
    if let Some(old) = old
        && old.state != next.state
    {
        write.set_gateway_member(
            loop_name,
            gateway_id,
            old.state.as_str(),
            old.filed_ns,
            &old.id,
            false,
        )?;
    }
    if old.is_none_or(|old| old.state != next.state) {
        write.set_gateway_member(
            loop_name,
            gateway_id,
            next.state.as_str(),
            next.filed_ns,
            &next.id,
            true,
        )?;
    }
    Ok(())
}

/// Stage one owner-validated filing or current-state change through the named
/// request, history, membership and summary writes. The caller retains the
/// transaction until it has staged its operation outcome and commits it.
///
/// # Errors
/// Refuses a changed filing identity, invalid transition or damaged stored row.
fn stage_current_change(
    write: &mut Mutation<'_>,
    before: Option<&CheckedRequest>,
    next: &Request,
    operation_id: &str,
    journal_event: Option<&Value>,
) -> Result<u64, Error> {
    stage_current_change_inner(write, before, next, operation_id, journal_event, None)
}

#[allow(clippy::indexing_slicing)] // The decoded record and checked door body have fixed fields.
fn stage_door_record_change(
    write: &mut Mutation<'_>,
    before: &CheckedRequest,
    next: &Request,
    operation_id: &str,
    record: &DoorRecord,
) -> Result<u64, Error> {
    if next.body["record"] != *record.value()
        || next.body["source_id"] != before.body["source_id"]
        || !matches!(
            next.kind.as_str(),
            "door-before-effect" | "door-after-effect"
        )
    {
        return Err(failure("checked door record differs from changed body"));
    }
    let saved = DoorRecord::decode(before.body["record"].clone())
        .map_err(|error| Error::new(error.kind.name(), error.detail))?;
    record
        .check_source(&saved)
        .map_err(|error| Error::new(error.kind.name(), error.detail))?;
    stage_current_change_inner(write, Some(before), next, operation_id, None, Some(record))
}

#[allow(clippy::too_many_lines)] // Keep the new payload, current, history and memberships in one stage.
fn stage_current_change_inner(
    write: &mut Mutation<'_>,
    before: Option<&CheckedRequest>,
    next: &Request,
    operation_id: &str,
    journal_event: Option<&Value>,
    door_record: Option<&DoorRecord>,
) -> Result<u64, Error> {
    next.validate(&kinds())?;
    let old = before.map(checked_request).transpose()?;
    if let Some(old) = &old
        && (old.id != next.id
            || old.kind != next.kind
            || (old.body != next.body && door_record.is_none())
            || old.worker != next.worker
            || old.run != next.run
            || old.filed_ns != next.filed_ns)
    {
        return Err(Error::new("requests-conflict", &next.id));
    }
    let ordinal = before
        .map(|row| {
            row.current
                .get("history_tip")
                .unwrap_or(&Value::Null)
                .as_u64()
                .and_then(|tip| tip.checked_add(1))
                .ok_or_else(|| failure("history ordinal exhausted"))
        })
        .transpose()?
        .unwrap_or(0);
    let mut current = serde_json::to_value(next).map_err(failure)?;
    let fields = current
        .as_object_mut()
        .ok_or_else(|| failure("current projection"))?;
    fields.remove("review_history");
    fields.insert("history_tip".to_owned(), Value::from(ordinal));
    fields.insert("logical_bytes".to_owned(), Value::from(0));
    let body_role = if let Some(old) = &old
        && old.body != next.body
    {
        if door_record.is_none() {
            return Err(failure("door record required for changed body"));
        }
        let role = format!("body/{ordinal}");
        write.add_payload(&next.id, &role, &next.body)?;
        Value::String(role)
    } else {
        before.map_or_else(
            || Value::from("body/0"),
            |row| row.current.get("body").cloned().unwrap_or(Value::Null),
        )
    };
    fields.insert("body".to_owned(), body_role);
    let result_role = if next.service_result.as_ref()
        == old
            .as_ref()
            .and_then(|request| request.service_result.as_ref())
    {
        before.map_or(Value::Null, |row| {
            row.current
                .get("service_result")
                .cloned()
                .unwrap_or(Value::Null)
        })
    } else {
        let result = next
            .service_result
            .as_ref()
            .ok_or_else(|| failure("service result cannot be cleared"))?;
        let role = format!("service-result/{ordinal}");
        write.add_payload(&next.id, &role, result)?;
        Value::String(role)
    };
    fields.insert("service_result".to_owned(), result_role);
    if before.is_none() {
        write.add_payload(&next.id, "body/0", &next.body)?;
    }
    write.set_current(&next.id, before.map(|row| &row.current), &current)?;
    let event = json!({"operation_id":operation_id,"previous":ordinal.checked_sub(1),
        "current":current,"journal":journal_event});
    write.append_history(&next.id, ordinal, &event)?;
    stage_gateway_membership(write, old.as_ref(), next)?;
    if old.as_ref().and_then(|row| row.review.as_ref()) != next.review.as_ref()
        && let Some(review) = next.review.as_ref()
    {
        write.add_review_id(&next.id, &review.review_id, ordinal)?;
    }
    if let Some(old) = &old {
        if old.state.pending() {
            write.set_pending(&old.kind, old.state.as_str(), old.filed_ns, &old.id, false)?;
        }
        write.adjust_kind_count(&old.kind, old.state.as_str(), -1)?;
    } else {
        write.add_run_member(&next.run, &next.id)?;
        write.adjust_live_count(1)?;
    }
    if next.state.pending() {
        write.set_pending(
            &next.kind,
            next.state.as_str(),
            next.filed_ns,
            &next.id,
            true,
        )?;
    }
    write.adjust_kind_count(&next.kind, next.state.as_str(), 1)?;
    stage_run_summary(write, next, old.as_ref())?;
    Ok(ordinal)
}

/// A service stage returns one of the existing closed domain results. The
/// result is provisional until the common owner entry commits it.
#[derive(Debug)]
pub struct StagedServiceAnswer {
    result: ServiceResult,
    newly_acquired: bool,
    unchanged_retry: bool,
}

impl StagedServiceAnswer {
    pub(crate) const fn claimed(newly_acquired: bool) -> Self {
        Self {
            result: ServiceResult::Claimed(newly_acquired),
            newly_acquired,
            unchanged_retry: false,
        }
    }

    pub(crate) const fn completed() -> Self {
        Self {
            result: ServiceResult::Completed,
            newly_acquired: false,
            unchanged_retry: false,
        }
    }

    pub(crate) const fn waiter_gone() -> Self {
        Self {
            result: ServiceResult::WaiterGone,
            newly_acquired: false,
            unchanged_retry: false,
        }
    }

    const fn unchanged_retry(mut self) -> Self {
        self.unchanged_retry = true;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceResult {
    Claimed(bool),
    Completed,
    WaiterGone,
}

impl ServiceResult {
    fn into_value(self) -> Value {
        match self {
            Self::Claimed(claimed) => json!({"claimed":claimed}),
            Self::Completed => json!({"completed":true}),
            Self::WaiterGone => json!({"waiter_gone":true}),
        }
    }
}

/// The owner validates the command and authority; the subordinate service
/// module supplies only the domain transition within the borrowed stage.
pub trait ServiceStager {
    fn stage_service(
        &self,
        stage: &mut OwnerStage<'_, '_>,
        command: &ValidatedServiceCommand,
        before: Option<&CheckedRequest>,
    ) -> Result<StagedServiceAnswer, Error>;
}

/// The closed service document, validated before the stage receives it.
pub struct ValidatedServiceCommand {
    action: ServiceAction,
    id: String,
    claim: Option<String>,
    result: Option<Value>,
    #[allow(dead_code)] // The closed-document equality witness is read by decoder tests.
    document: Value,
    door: Option<service::door::Document>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceAction {
    DoorClaim,
    DoorEffect,
    DoorWithdraw,
    DoorReply,
    GatewayClaim,
    GatewayComplete,
    GatewayWithdraw,
}

impl ServiceAction {
    const fn name(self) -> &'static str {
        match self {
            Self::DoorClaim => "claim",
            Self::DoorEffect => "effect",
            Self::DoorWithdraw => "withdraw",
            Self::DoorReply => "reply",
            Self::GatewayClaim => "gateway-claim",
            Self::GatewayComplete => "gateway-complete",
            Self::GatewayWithdraw => "gateway-withdraw",
        }
    }

    fn accepts_kind(self, kind: &str) -> bool {
        match self {
            Self::DoorClaim | Self::DoorWithdraw => matches!(kind, "door-before-effect"),
            Self::DoorEffect | Self::DoorReply => {
                matches!(kind, "door-before-effect" | "door-after-effect")
            }
            Self::GatewayClaim | Self::GatewayComplete | Self::GatewayWithdraw => {
                kind == "gateway-proposal"
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceEnvelopeWire {
    schema: u32,
    command: String,
    operation_id: String,
    preimages: Box<serde_json::value::RawValue>,
    document: Box<serde_json::value::RawValue>,
}

/// Preserve duplicate detection through the envelope's dynamic preimage object.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON without repeated object members")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(value)))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(value)))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .map(UniqueValue)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(value) = values.next_element::<UniqueValue>()? {
                    out.push(value.0);
                }
                Ok(UniqueValue(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, value)) = values.next_entry::<String, UniqueValue>()? {
                    if out.insert(key, value.0).is_some() {
                        return Err(A::Error::custom("repeated envelope member"));
                    }
                }
                Ok(UniqueValue(Value::Object(out)))
            }
        }
        decoder.deserialize_any(UniqueVisitor)
    }
}

/// A closed envelope whose named current row remains a precondition, not
/// authority. The owner checks that row after replay lookup for fresh work.
pub struct ValidatedServiceEnvelope {
    pub(crate) operation_id: String,
    pub(crate) expected: Value,
    pub(crate) command: ValidatedServiceCommand,
    pub(crate) input: Value,
}

impl ValidatedServiceEnvelope {
    pub(crate) fn parse(input: &[u8]) -> Result<Self, Error> {
        if input.len() > 64 * 1024 {
            return Err(failure("service envelope too large"));
        }
        let value: Value = serde_json::from_slice(input).map_err(failure)?;
        let wire: ServiceEnvelopeWire = serde_json::from_slice(input).map_err(failure)?;
        if wire.schema != 1
            || wire.operation_id.len() != 32
            || !wire
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(failure("service envelope schema or operation identity"));
        }
        let action = match wire.command.as_str() {
            "claim" => ServiceAction::DoorClaim,
            "effect" => ServiceAction::DoorEffect,
            "withdraw" => ServiceAction::DoorWithdraw,
            "gateway-claim" => ServiceAction::GatewayClaim,
            "gateway-complete" => ServiceAction::GatewayComplete,
            "gateway-withdraw" => ServiceAction::GatewayWithdraw,
            "reply" => ServiceAction::DoorReply,
            _ => return Err(failure("service command")),
        };
        let command = ValidatedServiceCommand::parse_raw(action, wire.document.get())?;
        let preimages: UniqueValue = serde_json::from_str(wire.preimages.get()).map_err(failure)?;
        let preimages = preimages
            .0
            .as_object()
            .ok_or_else(|| failure("service preimages object"))?;
        if preimages.len() != 1 {
            return Err(failure("service preimage count"));
        }
        let expected = preimages
            .get(command.id())
            .filter(|value| !value.is_null())
            .cloned()
            .ok_or_else(|| failure("service current preimage absent"))?;
        if !expected.is_object() {
            return Err(failure("service current preimage"));
        }
        Ok(Self {
            operation_id: wire.operation_id,
            expected,
            command,
            input: value,
        })
    }
}

fn service_staging_available(action: ServiceAction) -> Result<(), Error> {
    if matches!(
        action,
        ServiceAction::DoorClaim
            | ServiceAction::DoorEffect
            | ServiceAction::DoorWithdraw
            | ServiceAction::DoorReply
    ) {
        return Err(Error::new(
            "request-store-unavailable",
            "door contribution validation unavailable",
        ));
    }
    Ok(())
}

impl ValidatedServiceCommand {
    /// Decode the routed service document; door fields have one closed decoder.
    #[allow(dead_code)] // Direct decoder fixtures avoid constructing a full service envelope.
    pub(crate) fn parse(action: ServiceAction, document: &Value) -> Result<Self, Error> {
        let raw = serde_json::to_string(document).map_err(failure)?;
        Self::parse_raw(action, &raw)
    }

    pub(crate) fn parse_raw(action: ServiceAction, raw: &str) -> Result<Self, Error> {
        let door = service::door::Document::parse(action, raw)?;
        let document: Value = serde_json::from_str(raw).map_err(failure)?;
        if door.is_none() {
            let fields: &[&str] = match action {
                ServiceAction::GatewayClaim => &["schema", "id", "claim"],
                ServiceAction::GatewayComplete => &["schema", "id", "claim", "result"],
                ServiceAction::GatewayWithdraw => &["schema", "id"],
                _ => return Err(failure("service command")),
            };
            if document.get("schema") != Some(&json!(1))
                || !document.as_object().is_some_and(|object| {
                    object.len() == fields.len()
                        && fields.iter().all(|field| object.contains_key(*field))
                })
            {
                return Err(failure("service document fields"));
            }
        }
        let id = document
            .get("id")
            .unwrap_or(&Value::Null)
            .as_str()
            .filter(|id| {
                id.len() == 64
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| failure("service request identity"))?;
        let claim = if matches!(
            action,
            ServiceAction::GatewayWithdraw | ServiceAction::DoorWithdraw | ServiceAction::DoorReply
        ) || (action == ServiceAction::DoorEffect
            && document.get("claim") == Some(&Value::Null))
        {
            None
        } else {
            Some(
                document
                    .get("claim")
                    .unwrap_or(&Value::Null)
                    .as_str()
                    .filter(|claim| !claim.trim().is_empty())
                    .ok_or_else(|| failure("service claim"))?
                    .to_owned(),
            )
        };
        let result = if matches!(
            action,
            ServiceAction::DoorEffect | ServiceAction::GatewayComplete
        ) {
            if !document.get("result").is_some_and(Value::is_object) {
                return Err(failure("service result"));
            }
            document.get("result").cloned()
        } else {
            None
        };
        Ok(Self {
            action,
            id: id.to_owned(),
            claim,
            result,
            document: document.clone(),
            door,
        })
    }

    pub(crate) const fn action(&self) -> ServiceAction {
        self.action
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn claim(&self) -> Option<&str> {
        self.claim.as_deref()
    }

    fn claim_matches_kind(&self, kind: &str) -> bool {
        self.action != ServiceAction::DoorEffect
            || (self.claim.is_none() == (kind == "door-after-effect"))
    }

    pub(crate) const fn result(&self) -> Option<&Value> {
        self.result.as_ref()
    }

    /// The closed document, including door contribution fields whose nested
    /// interpretation belongs to the shared record domain.
    #[allow(dead_code)] // Used by the decoder's round-trip fixture.
    pub(crate) const fn document(&self) -> &Value {
        &self.document
    }

    pub(crate) const fn door(&self) -> Option<&service::door::Document> {
        self.door.as_ref()
    }
}

/// One current-state command. The permission owner interprets the command and
/// its caller; a supplied record or selector does not confer authority.
#[derive(Clone, Copy)]
pub enum AddressedChange<'a> {
    File(&'a Request),
    Triage(&'a Value),
    Review { id: &'a str, now_ns: u64 },
    Adjudicate(&'a Value),
}

impl AddressedChange<'_> {
    const fn name(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Triage(_) => "triage",
            Self::Review { .. } => "review",
            Self::Adjudicate(_) => "adjudicate",
        }
    }

    fn document(&self) -> Value {
        match self {
            Self::File(record) => json!({"record":record}),
            Self::Triage(document) | Self::Adjudicate(document) => (*document).clone(),
            Self::Review { id, now_ns } => json!({"id":id,"now_ns":now_ns}),
        }
    }
}

fn checked_preimage(
    write: &Mutation<'_>,
    id: &str,
    expected: Option<&Value>,
) -> Result<Option<CheckedRequest>, Error> {
    let before = write.request(id)?;
    if before.as_ref().map(|row| &row.current) != expected {
        return Err(Error::new(
            "request-store-conflict",
            format!("current preimage changed for {id}"),
        ));
    }
    Ok(before)
}

fn approval_member(
    write: &mut Mutation<'_>,
    request: &Request,
    disposition_ordinal: u64,
) -> Result<(), Error> {
    let source = &request.body;
    let string = |field: &str| {
        source[field]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| failure(format!("approval source {field}")))
    };
    let optional = |field: &str| source[field].as_str().map(str::to_owned);
    let event_id = string("event_id")?;
    let order = write.allocate_approval_order()?;
    let key = Key::new(
        Table::Approvals,
        vec![
            Field::String(string("scope")?),
            Field::String(string("loop_name")?),
            Field::String(string("role")?),
            Field::String(string("tool")?),
            Field::String(string("cwd")?),
            Field::String(string("request_digest")?),
            Field::String(string("general_rubric_digest")?),
            Field::OptionalString(optional("owner_rubric_digest")),
            Field::OptionalString(optional("domain_rubric_digest")),
            Field::Unsigned(order),
            Field::String(event_id),
        ],
    )?;
    let value = json!({"source":{"request_id":request.id,"ordinal":0},
        "disposition":{"request_id":request.id,"ordinal":disposition_ordinal}});
    write.change_approval(&key, None, Some(&value))
}

#[allow(clippy::indexing_slicing)] // Decoded door records have the three named source fields.
fn door_label_source_fields<'a>(record: &'a DoorRecord, treatment: &'a str) -> [&'a str; 4] {
    [
        record.value()["class"].as_str().unwrap_or_default(),
        record.value()["operation"].as_str().unwrap_or_default(),
        record.value()["shape_key"].as_str().unwrap_or_default(),
        treatment,
    ]
}

#[allow(clippy::indexing_slicing)] // Label objects are decoded before source membership moves.
fn stage_new_door_label_source(
    write: &mut Mutation<'_>,
    id: &str,
    before: &DoorRecord,
    after: &DoorRecord,
    ordinal: u64,
) -> Result<(), Error> {
    let prior_treatment = before.value()["label"]["treatment"].as_str();
    let next_treatment = after.value()["label"]["treatment"]
        .as_str()
        .ok_or_else(|| failure("new door label absent"))?;
    if prior_treatment.is_some() {
        return Err(Error::new(
            "request-store-integrity",
            "prior door label before decision",
        ));
    }
    let next = door_label_source_fields(after, next_treatment);
    write.add_learned_evidence(next[0], next[1], next[2], next[3], id, ordinal)
}

fn stage_decided(
    write: &mut Mutation<'_>,
    before: &CheckedRequest,
    next: &Request,
    operation_id: &str,
    caller: &CallerRole,
) -> Result<u64, Error> {
    let first_decision =
        before.current.get("decision").is_some_and(Value::is_null) && next.decision.is_some();
    let disposition = if next.kind == "permission-case" && first_decision {
        Some(super::requests::disposition(next, caller)?)
    } else {
        None
    };
    let ordinal = stage_current_change(
        write,
        Some(before),
        next,
        operation_id,
        disposition.as_ref(),
    )?;
    if disposition
        .as_ref()
        .is_some_and(|row| row["outcome"] == "adjudicated-approved")
    {
        approval_member(write, next, ordinal)?;
    }
    Ok(ordinal)
}

#[allow(clippy::indexing_slicing)] // The stored body and projected decision have checked shapes.
fn stage_door_decided(
    write: &mut Mutation<'_>,
    before: &CheckedRequest,
    next: &Request,
    operation_id: &str,
) -> Result<u64, Error> {
    let old = checked_request(before)?;
    if !is_door_kind(&next.kind) {
        return Err(failure("door decision row kind"));
    }
    let old_record = DoorRecord::decode(before.body["record"].clone())
        .map_err(|error| Error::new(error.kind.name(), error.detail))?;
    if before.body["source_id"] != old_record.id() {
        return Err(failure("door source identity differs from record"));
    }
    let at = request_core::utc_time(request_core::now_ns()?);
    let projected = old_record
        .project(
            &old_record,
            DoorProjection {
                common_id: &next.id,
                marked: next.state == request_core::State::Marked,
                review_id: next.review.as_ref().map(|review| review.review_id.as_str()),
                review_at: next.review.as_ref().map(|review| review.at.as_str()),
                decision: next.decision.as_ref().map(|decision| DoorDecision {
                    outcome: &decision.answer["outcome"],
                    reason: &decision.reason,
                    adjudicated: next.decision_state == Some(request_core::State::Adjudicated),
                }),
                at: &at,
            },
        )
        .map_err(|error| Error::new(error.kind.name(), error.detail))?;
    let mut changed = next.clone();
    changed.body["record"] = projected.value().clone();
    if changed.kind == "door-before-effect"
        && changed.waiter_gone
        && changed.state == request_core::State::ServicePending
        && changed.service_claim.is_none()
    {
        let departed = format!("departed:{}", changed.id);
        changed.claim_service(&departed)?;
    }
    let ordinal = stage_door_record_change(write, before, &changed, operation_id, &projected)?;
    let new_label = next.decision.is_some()
        && (old.decision != next.decision || old.decision_state != next.decision_state);
    contribution::stage(
        write,
        &next.id,
        Some(&old_record),
        &projected,
        ordinal,
        new_label,
    )?;
    Ok(ordinal)
}

fn checked_change_authority(
    journal: &Journal,
    caller: &CallerRole,
    action: &str,
    before: Option<&Request>,
    next: &Request,
) -> Result<(), Error> {
    let mut previous = Collection::default();
    previous.requests.extend(before.cloned());
    let mut changed = Collection::default();
    changed.requests.push(next.clone());
    gateway_authority(journal, caller, action, &previous, &changed)?;
    permission_authority(journal, caller, &previous, &changed)
}

fn checked_receiving_binding(caller: &CallerRole, request: &Request) -> Result<(), Error> {
    let wrong_loop = matches!(
        request.kind.as_str(),
        "gateway-proposal" | "permission-case"
    ) && request.body.get("loop_name").and_then(Value::as_str)
        != caller.loop_name();
    let wrong_scope = request.kind == "permission-case"
        && request.body.get("scope").and_then(Value::as_str) != Some("loop");
    if wrong_loop || wrong_scope {
        return Err(Error::new("requests-authority", &request.id));
    }
    Ok(())
}

// Replay cannot use a caller's old preimage as authority: the successful
// operation may already have changed that row. Read the checked current row,
// or validate the filing document, before consulting the saved outcome.
fn checked_receiving_change_authority(
    caller: &CallerRole,
    write: &Mutation<'_>,
    command: AddressedChange<'_>,
) -> Result<(), Error> {
    let check_id = |id: &str| {
        let before = write
            .request(id)?
            .ok_or_else(|| Error::new("requests-unknown-id", id))?;
        checked_receiving_binding(caller, &checked_request(&before)?)
    };
    match command {
        AddressedChange::File(record) => {
            record.validate(&kinds())?;
            checked_receiving_binding(caller, record)
        }
        AddressedChange::Triage(document) => {
            let items = document["items"]
                .as_array()
                .ok_or_else(|| failure("triage items"))?;
            for item in items {
                let id = item["id"]
                    .as_str()
                    .ok_or_else(|| failure("triage identity"))?;
                check_id(id)?;
            }
            Ok(())
        }
        AddressedChange::Review { id, .. } => check_id(id),
        AddressedChange::Adjudicate(document) => check_id(
            document["id"]
                .as_str()
                .ok_or_else(|| failure("adjudication identity"))?,
        ),
    }
}

fn checked_service_authority(
    journal: &Journal,
    caller: &CallerRole,
    loop_entry: &crate::role::RegistryEntry,
    write: &Mutation<'_>,
    command: &ValidatedServiceCommand,
) -> Result<(), Error> {
    if journal.scope != Scope::Loop || loop_entry.state_root() != journal.registered_root.as_deref()
    {
        return Err(failure("service requires a registered loop root"));
    }
    let entry = caller
        .entry()
        .ok_or_else(|| Error::new("requests-authority", command.id()))?;
    if entry.state_root() != journal.registered_root.as_deref() || entry.name() != loop_entry.name()
    {
        return Err(Error::new("requests-authority", command.id()));
    }
    let before = write
        .request(command.id())?
        .ok_or_else(|| Error::new("requests-unknown-id", command.id()))?;
    let row = checked_request(&before)?;
    if !command.action().accepts_kind(&row.kind) {
        return Err(Error::new(
            "requests-kind",
            "service command does not accept row kind",
        ));
    }
    if !command.claim_matches_kind(&row.kind) {
        return Err(Error::new(
            "requests-kind",
            "service claim does not match row kind",
        ));
    }
    if row.kind == "gateway-proposal"
        && row.body.get("loop_name").and_then(Value::as_str) != Some(loop_entry.name())
    {
        return Err(Error::new("requests-authority", command.id()));
    }
    Ok(())
}

fn addressed_caller(journal: &Journal, caller: &CallerRole) -> Result<(), Error> {
    if journal.scope != Scope::Loop
        || !caller.is_orchestrator()
        || journal.registered_root.is_none()
        || caller
            .entry()
            .and_then(crate::role::RegistryEntry::state_root)
            != journal.registered_root.as_deref()
    {
        return Err(failure("adjudicator has no registered loop authority"));
    }
    Ok(())
}

fn approval_match_prefix(request: &super::ApprovalRequest<'_>) -> Result<KeyPrefix, Error> {
    let loop_name = request
        .role()
        .loop_name()
        .ok_or_else(|| failure("approval request has no loop name"))?;
    KeyPrefix::new(
        Table::Approvals,
        vec![
            Field::String(request.scope().as_str().to_owned()),
            Field::String(loop_name.to_owned()),
            Field::String("orchestrator".to_owned()),
            Field::String(request.tool().to_owned()),
            Field::String(request.cwd().to_owned()),
            Field::String(request.request_digest().to_owned()),
            Field::String(request.general_rubric_digest().to_owned()),
            Field::OptionalString(request.owner_rubric_digest().map(str::to_owned)),
            Field::OptionalString(request.domain_rubric_digest().map(str::to_owned)),
        ],
    )
}

fn approval_journal(value: &Value) -> Result<&serde_json::Map<String, Value>, Error> {
    value
        .get("journal")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::new("request-store-integrity", "approval evidence absent"))
}

fn approval_candidate(
    candidate: &ApprovalVisit,
    request: &super::ApprovalRequest<'_>,
    loop_name: &str,
) -> Result<ApprovalStep, Error> {
    let source = approval_journal(candidate.source())?;
    let disposition = approval_journal(candidate.disposition())?;
    if !super::candidate_has_unconsumed_approval(&[disposition], &[], source, loop_name)
        .map_err(failure)?
    {
        return Ok(ApprovalStep::Continue);
    }
    super::validate_approval_binding(source, request).map_err(failure)?;
    let decided = candidate
        .current()
        .pointer("/decision/answer/outcome")
        .and_then(Value::as_str);
    if decided != disposition.get("outcome").and_then(Value::as_str) {
        return Err(Error::new(
            "request-store-integrity",
            "approval decision differs from disposition",
        ));
    }
    Ok(ApprovalStep::Select)
}

struct AddressedMutationAnswer {
    result: Value,
    replayed: bool,
    fresh_claim: bool,
}

struct StagedMutationAnswer {
    result: Value,
    newly_acquired: bool,
    unchanged_retry: bool,
}

// Every addressed writer uses this one owner-held transaction sequence. The
// authority callback runs before outcome replay; the stage borrows the live
// mutation and cannot commit or return a fresh-claim indication itself.
#[allow(clippy::too_many_arguments)] // Authority, staging and admission share the transaction.
fn run_addressed_mutation(
    journal: &Journal,
    nested: &dyn NestedSchemas,
    operation_id: &str,
    input: &Value,
    due: Instant,
    authorize: impl FnOnce(&Mutation<'_>) -> Result<(), Error>,
    stage: impl FnOnce(&mut OwnerStage<'_, '_>) -> Result<Option<StagedMutationAnswer>, Error>,
    admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
) -> Result<Option<AddressedMutationAnswer>, Error> {
    if operation_id.len() != 32
        || !operation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(failure("operation identity"));
    }
    let directory = journal.request_directory()?;
    request_core::transaction::require_publication(&directory)?;
    let _outer = super::request_lock::acquire(&directory, journal)?;
    let store = request_core::serial::open(&directory)?;
    let registry = kinds();
    let evidence = PermissionEvidence { nested };
    let domains = KindSchemas::new(&registry, &evidence);
    let mut write = store.begin_mutation_until(&domains, due, Duration::from_millis(10))?;
    authorize(&write)?;
    if input.get("command").and_then(Value::as_str) == Some("consume-approval")
        && let Some(previous) = write.checked_operation(operation_id)?
        && let Some(prior_input) = previous.get("input")
        && prior_input != input
        && let Some(verdict) = input.pointer("/document/verdict")
    {
        let mut earlier = prior_input.clone();
        if let Some(document) = earlier.get_mut("document").and_then(Value::as_object_mut) {
            document.insert("verdict".to_owned(), verdict.clone());
            if earlier == *input {
                let event = previous
                    .get("result")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::new("request-store-integrity", "saved approval event absent")
                    })?;
                return Err(Error::new("approval-used-earlier", event));
            }
        }
    }
    if let Some(operation) = write.replay(operation_id, input)? {
        let result = operation
            .get("result")
            .cloned()
            .ok_or_else(|| Error::new("request-store-integrity", "saved result absent"))?;
        return Ok(Some(AddressedMutationAnswer {
            result,
            replayed: true,
            fresh_claim: false,
        }));
    }
    let (staged, named, outcomes) = {
        let mut owner_stage = OwnerStage::new(&mut write, operation_id);
        let Some(staged) = stage(&mut owner_stage)? else {
            return Ok(None);
        };
        let (named, outcomes) = owner_stage.finish()?;
        (staged, named, outcomes)
    };
    if staged.unchanged_retry {
        if !named.is_empty() || !outcomes.is_empty() {
            return Err(Error::new(
                "request-store-integrity",
                "unchanged retry staged rows",
            ));
        }
        return Ok(Some(AddressedMutationAnswer {
            result: staged.result,
            replayed: true,
            fresh_claim: false,
        }));
    }
    let generation_key = Key::new(
        Table::Metadata,
        vec![Field::String("generation".to_owned())],
    )?;
    let generation = write
        .checked_row(&generation_key)?
        .and_then(|value| value.as_u64())
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| failure("operation generation"))?;
    let totals = write.prepare_totals()?;
    admit(&totals)?;
    let operation = json!({"input":input,
        "generation":generation,"outcomes":outcomes,"result":staged.result});
    write.add_operation(operation_id, &operation, &named)?;
    write.commit()?;
    Ok(Some(AddressedMutationAnswer {
        result: staged.result,
        replayed: false,
        fresh_claim: staged.newly_acquired,
    }))
}

#[allow(clippy::too_many_lines)] // Keep the four existing domain commands at one stage.
fn is_door_kind(kind: &str) -> bool {
    matches!(kind, "door-before-effect" | "door-after-effect")
}

#[allow(clippy::too_many_lines)] // Keep the four checked decision forms beside their shared stage routing.
fn stage_addressed_change(
    stage: &mut OwnerStage<'_, '_>,
    journal: &Journal,
    caller: &CallerRole,
    command: AddressedChange<'_>,
    expected: &BTreeMap<String, Value>,
) -> Result<Value, Error> {
    let registry = kinds();
    match command {
        AddressedChange::File(record) => {
            record.validate(&registry)?;
            if *record
                != Request::filed(
                    record.id.clone(),
                    record.kind.clone(),
                    record.body.clone(),
                    record.worker.clone(),
                    record.run.clone(),
                    record.filed_ns,
                )
            {
                return Err(failure("filing is not an undecided current request"));
            }
            checked_change_authority(journal, caller, command.name(), None, record)?;
            if !expected.is_empty() {
                return Err(failure("file requires an absent current preimage"));
            }
            stage.preimage(&record.id, None)?;
            if record.kind == "permission-case"
                && (record.body.get("event").and_then(Value::as_str) != Some("escalated")
                    || record.body.get("event_id").and_then(Value::as_str)
                        != Some(record.run.as_str())
                    || record.id != request_core::request_id(record.run.as_bytes()))
            {
                return Err(failure("permission filing source binding"));
            }
            let journal_event = (record.kind == "permission-case").then_some(&record.body);
            if is_door_kind(&record.kind) {
                stage.stage_door_filed(record)?;
            } else {
                stage.stage_current(None, record, journal_event)?;
            }
            Ok(json!({"filed":1}))
        }
        AddressedChange::Triage(document) => {
            let items = document["items"]
                .as_array()
                .ok_or_else(|| failure("triage items"))?;
            let mut selected = Collection::default();
            let mut befores = Vec::new();
            for item in items {
                let id = item["id"]
                    .as_str()
                    .ok_or_else(|| failure("triage identity"))?;
                let prior = expected
                    .get(id)
                    .ok_or_else(|| failure("triage preimage absent"))?;
                let before = stage
                    .preimage(id, Some(prior))?
                    .ok_or_else(|| Error::new("requests-unknown-id", id))?;
                selected.requests.push(checked_request(&before)?);
                befores.push(before);
            }
            let result = selected.triage(document, &registry)?;
            for (before, next) in befores.iter().zip(&selected.requests) {
                let old = checked_request(before)?;
                checked_change_authority(journal, caller, command.name(), Some(&old), next)?;
                if is_door_kind(&next.kind) {
                    stage.stage_door_decided(before, next)?;
                } else {
                    stage.stage_decided(before, next, caller)?;
                }
            }
            Ok(result)
        }
        AddressedChange::Review { id, now_ns } => {
            let prior = expected
                .get(id)
                .ok_or_else(|| failure("review preimage absent"))?;
            let before = stage
                .preimage(id, Some(prior))?
                .ok_or_else(|| Error::new("requests-unknown-id", id))?;
            let mut next = checked_request(&before)?;
            next.review_at_with_index(now_ns, |review_id| stage.review_id_occupied(id, review_id))?;
            let old = checked_request(&before)?;
            checked_change_authority(journal, caller, command.name(), Some(&old), &next)?;
            let ordinal = if is_door_kind(&next.kind) {
                stage.stage_door_decided(&before, &next)?
            } else {
                stage.stage_current(Some(&before), &next, None)?
            };
            stage.complete_request_result(&next, ordinal)
        }
        AddressedChange::Adjudicate(document) => {
            let id = document["id"]
                .as_str()
                .ok_or_else(|| failure("adjudication identity"))?;
            let prior = expected
                .get(id)
                .ok_or_else(|| failure("adjudication preimage absent"))?;
            let before = stage
                .preimage(id, Some(prior))?
                .ok_or_else(|| Error::new("requests-unknown-id", id))?;
            let mut selected = Collection::default();
            selected.requests.push(checked_request(&before)?);
            let next = selected.adjudicate(document, &registry)?;
            let old = checked_request(&before)?;
            checked_change_authority(journal, caller, command.name(), Some(&old), &next)?;
            let ordinal = if is_door_kind(&next.kind) {
                stage.stage_door_decided(&before, &next)?
            } else {
                stage.stage_decided(&before, &next, caller)?
            };
            stage.complete_request_result(&next, ordinal)
        }
    }
}

impl super::ReviewJournal {
    /// File one loop escalation produced by the hook through the addressed owner.
    /// The hook's encoded record is the immutable permission source; the caller
    /// does not supply a request row or a derived contribution.
    ///
    /// # Errors
    /// Refuses a non-escalation, wrong scope, damaged record, missing authority,
    /// failed admission or an uncommittable store mutation.
    pub fn addressed_file_escalation(
        &self,
        caller: &CallerRole,
        nested: &dyn NestedSchemas,
        record: &super::EscalationRecord,
        operation_id: &str,
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        if record.scope() != "loop" || record.classification() != Some("suspicious") {
            return Err(failure("loop escalation source required"));
        }
        let body = super::escalation_value(record).map_err(failure)?;
        let event_id = record.event_id();
        let filed_ns = request_core::parse_utc_time(record.recorded_at())
            .ok_or_else(|| failure("escalation timestamp"))?;
        let row = super::requests::filed_escalation(event_id, body, filed_ns);
        self.addressed_change(
            caller,
            nested,
            AddressedChange::File(&row),
            &BTreeMap::new(),
            operation_id,
            due,
            admit,
        )
    }

    /// Find the first eligible approval in a read-only addressed snapshot.
    /// Audit does not consume the member or publish a verdict.
    ///
    /// # Errors
    /// Refuses unregistered authority, a changed command digest, reached damaged
    /// evidence or an unavailable store.
    pub fn addressed_audit_approval(
        &self,
        request: &super::ApprovalRequest<'_>,
        nested: &dyn NestedSchemas,
        due: Instant,
    ) -> Result<Option<String>, Error> {
        if request.scope() != Scope::Loop || !request.role().is_orchestrator() {
            return Ok(None);
        }
        addressed_caller(&self.journal, request.role())?;
        if request.mode() != super::Mode::Audit {
            return Err(failure("audit approval requires audit mode"));
        }
        if request.request_digest()
            != super::request_digest(request.tool(), request.cwd(), request.command())
        {
            return Err(failure("approval request digest differs from command"));
        }
        let prefix = approval_match_prefix(request)?;
        let root = self.journal.request_directory()?;
        if !request_core::serial::store_present(&root)? {
            return Ok(None);
        }
        let read = request_core::serial::open_read_only(&root)?;
        let registry = kinds();
        let evidence = PermissionEvidence { nested };
        read.with_scope(due, |scope| {
            scope
                .select_approval(&prefix, &registry, &evidence, |candidate| {
                    let loop_name = request
                        .role()
                        .loop_name()
                        .ok_or_else(|| failure("approval caller loop absent"))?;
                    approval_candidate(candidate, request, loop_name)
                })
                .and_then(|candidate| {
                    candidate
                        .map(|visit| {
                            visit
                                .key()
                                .fields()
                                .last()
                                .and_then(|field| match field {
                                    Field::String(event_id) => Some(event_id.clone()),
                                    _ => None,
                                })
                                .ok_or_else(|| failure("approval event identity"))
                        })
                        .transpose()
                })
        })
    }

    /// Ask one private custody-owner question under a held registered loop root.
    /// The registered-root and effective-owner checks admit this read without a
    /// mutation role; selectors grant no authority. The permission owner supplies
    /// validators for its nested forms, and unknown forms refuse. Processes that
    /// share the custody owner's identity are not separated by this method.
    /// It does not select a live store format; no helper selector dispatches it.
    ///
    /// # Errors
    /// Refuses an unregistered root, unavailable addressed store, malformed
    /// question, or damaged selected state.
    pub fn addressed_query(
        &self,
        nested: &dyn NestedSchemas,
        input: &[u8],
        due: Instant,
    ) -> Result<Value, Error> {
        if self.journal.scope != Scope::Loop || self.journal.registered_root.is_none() {
            return Err(failure("addressed query requires registered loop"));
        }
        let root = self.journal.request_directory()?;
        let read = request_core::serial::open_read_only(&root)?;
        addressed_answer(&read, &PermissionEvidence { nested }, input, due)
    }

    /// Apply one current-state command under the registered permission owner's
    /// custody lock. The preimages are complete checked current rows supplied by
    /// the owner; an operation identity permits reconciliation after a lost reply.
    /// The calling domain checks the engine-prepared request and run totals for
    /// its existing admission limits before the outcome is recorded.
    /// This callable path does not change installed helper dispatch.
    ///
    /// # Errors
    /// Refuses unregistered authority, stale named rows, invalid transitions,
    /// damaged evidence or an uncommittable batch. A commit I/O failure retains
    /// the engine's distinct uncertain-outcome class.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Keep authority, staging and the single commit boundary together.
    pub fn addressed_change(
        &self,
        caller: &CallerRole,
        nested: &dyn NestedSchemas,
        command: AddressedChange<'_>,
        expected: &BTreeMap<String, Value>,
        operation_id: &str,
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        addressed_caller(&self.journal, caller)?;
        let input = json!({"command":command.name(),
            "document":{"command":command.document(),"expected":expected}});
        let answer = run_addressed_mutation(
            &self.journal,
            nested,
            operation_id,
            &input,
            due,
            |write| checked_receiving_change_authority(caller, write, command),
            |stage| {
                let result =
                    stage_addressed_change(stage, &self.journal, caller, command, expected)?;
                Ok(Some(StagedMutationAnswer {
                    result,
                    newly_acquired: false,
                    unchanged_retry: false,
                }))
            },
            admit,
        )?
        .ok_or_else(|| Error::new("request-store-integrity", "current-state result absent"))?;
        Ok(answer.result)
    }

    /// Stage one closed service command through the common owner mutation. The
    /// owner checks authority before replay, compares the named preimage and
    /// applies admission and commit around the borrowed `OwnerStage`.
    ///
    /// # Errors
    /// Refuses unregistered custody, a wrong kind or loop binding, an invalid
    /// command or stale named row, or an uncommittable batch. A lost commit
    /// reply retains the engine's distinct uncertain-outcome class.
    #[allow(clippy::too_many_arguments)] // The selected loop, domain and admission are separate owner checks.
    pub fn addressed_service(
        &self,
        caller: &CallerRole,
        loop_entry: &crate::role::RegistryEntry,
        nested: &dyn NestedSchemas,
        input: &[u8],
        stager: &impl ServiceStager,
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let envelope = ValidatedServiceEnvelope::parse(input)?;
        service_staging_available(envelope.command.action())?;
        self.addressed_service_inner(caller, loop_entry, nested, &envelope, stager, due, admit)
    }

    /// Apply a closed door command through the same checked owner mutation as
    /// other addressed service commands. The installed helper has no selector for it.
    ///
    /// # Errors
    /// Refuses a wrong command, authority, preimage, admission or commit.
    #[allow(clippy::too_many_arguments)] // The selected loop and admission are independent checks.
    pub fn addressed_door_service(
        &self,
        caller: &CallerRole,
        loop_entry: &crate::role::RegistryEntry,
        nested: &dyn NestedSchemas,
        input: &[u8],
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let envelope = ValidatedServiceEnvelope::parse(input)?;
        if !matches!(
            envelope.command.action(),
            ServiceAction::DoorClaim
                | ServiceAction::DoorEffect
                | ServiceAction::DoorWithdraw
                | ServiceAction::DoorReply
        ) {
            return Err(failure("door command required"));
        }
        self.addressed_service_inner(
            caller,
            loop_entry,
            nested,
            &envelope,
            &service::DoorService,
            due,
            admit,
        )
    }

    #[allow(clippy::too_many_arguments)] // The selected loop and admission are independent checks.
    fn addressed_service_inner(
        &self,
        caller: &CallerRole,
        loop_entry: &crate::role::RegistryEntry,
        nested: &dyn NestedSchemas,
        envelope: &ValidatedServiceEnvelope,
        stager: &impl ServiceStager,
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let command = &envelope.command;
        let operation_input = json!({"command":command.action().name(),"document":envelope.input});
        let answer = run_addressed_mutation(
            &self.journal,
            nested,
            &envelope.operation_id,
            &operation_input,
            due,
            |write| checked_service_authority(&self.journal, caller, loop_entry, write, command),
            |stage| {
                let before = stage.preimage(command.id(), Some(&envelope.expected))?;
                let service_answer = stage.stage_service(stager, command, before.as_ref())?;
                if service_answer.newly_acquired && !stage.has_staged(command.id()) {
                    return Err(Error::new(
                        "request-store-integrity",
                        "fresh claim has no staged row",
                    ));
                }
                if command.door().is_some()
                    && service_answer.unchanged_retry == stage.has_staged(command.id())
                {
                    return Err(Error::new(
                        "request-store-integrity",
                        "service stage change disagrees with its answer",
                    ));
                }
                let after = stage
                    .request(command.id())?
                    .ok_or_else(|| Error::new("request-store-integrity", "service row absent"))?;
                Ok(Some(StagedMutationAnswer {
                    result: json!({"result":service_answer.result.into_value(),"rows":[
                        {"id":command.id(),"record":addressed_record(&after)}]}),
                    newly_acquired: service_answer.newly_acquired,
                    unchanged_retry: service_answer.unchanged_retry,
                }))
            },
            admit,
        )?
        .ok_or_else(|| Error::new("request-store-integrity", "service answer absent"))?;
        let mut reply = answer.result;
        let object = reply
            .as_object_mut()
            .ok_or_else(|| Error::new("request-store-integrity", "saved service answer"))?;
        object.insert("schema".to_owned(), json!(1));
        object.insert("command".to_owned(), json!(command.action().name()));
        object.insert("operation_id".to_owned(), json!(envelope.operation_id));
        object.insert("replayed".to_owned(), json!(answer.replayed));
        if matches!(
            command.action(),
            ServiceAction::DoorClaim | ServiceAction::GatewayClaim
        ) {
            object.insert("fresh_claim".to_owned(), json!(answer.fresh_claim));
        }
        Ok(reply)
    }

    /// Stage a checked gateway command through the common in-process service
    /// entry. This callable adds no helper selector or execution authority.
    ///
    /// # Errors
    /// Refuses the same authority, preimage, domain or commit failures as
    /// `addressed_service`.
    #[allow(clippy::too_many_arguments)] // The selected loop, domain and admission remain separate checks.
    pub fn addressed_gateway_service(
        &self,
        caller: &CallerRole,
        loop_entry: &crate::role::RegistryEntry,
        nested: &dyn NestedSchemas,
        input: &[u8],
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Value, Error> {
        self.addressed_service(
            caller,
            loop_entry,
            nested,
            input,
            &service::GatewayService,
            due,
            admit,
        )
    }

    /// Consume the first eligible approval under the registered permission
    /// owner's transaction, retaining its correlated consumption and the
    /// issuing verdict. A repeated operation reads its committed answer; a
    /// fresh operation after consumption grants no second approval. This path
    /// is callable but not yet selected by the installed hook.
    ///
    /// # Errors
    /// Refuses unregistered authority, damaged reached evidence, an invalid
    /// binding, failed admission or a batch the engine cannot commit.
    #[allow(clippy::too_many_lines)] // Selection, paired evidence and the commit share one exclusion.
    pub fn addressed_consume_approval(
        &self,
        request: &super::ApprovalRequest<'_>,
        nested: &dyn NestedSchemas,
        operation_id: &str,
        due: Instant,
        admit: impl FnOnce(&request_core::serial::PreparedTotals) -> Result<(), Error>,
    ) -> Result<Option<String>, Error> {
        if request.scope() != Scope::Loop || !request.role().is_orchestrator() {
            return Ok(None);
        }
        addressed_caller(&self.journal, request.role())?;
        if request.mode() != super::Mode::Enforce {
            return Err(failure("consuming approval requires enforce mode"));
        }
        if request.request_digest()
            != super::request_digest(request.tool(), request.cwd(), request.command())
        {
            return Err(failure("approval request digest differs from command"));
        }
        if !request_core::serial::store_present(&self.journal.request_directory()?)? {
            return Ok(None);
        }
        let verdict = super::escalation_value(request.verdict()).map_err(failure)?;
        let input = json!({"command":"consume-approval","document":{
            "verdict":verdict,"tool_use_id":request.tool_use_id(),
            "request_digest":request.request_digest(),"tool":request.tool(),
            "cwd":request.cwd(),"command":request.command(),
            "general_rubric_digest":request.general_rubric_digest(),
            "owner_rubric_digest":request.owner_rubric_digest(),
            "domain_rubric_digest":request.domain_rubric_digest(),
            "loop_name":request.role().loop_name()}});
        let answer = run_addressed_mutation(
            &self.journal,
            nested,
            operation_id,
            &input,
            due,
            |_| addressed_caller(&self.journal, request.role()),
            |stage| {
                let Some(event_id) = stage.consume_approval(request)? else {
                    return Ok(None);
                };
                Ok(Some(StagedMutationAnswer {
                    result: Value::String(event_id),
                    newly_acquired: false,
                    unchanged_retry: false,
                }))
            },
            admit,
        )?;
        answer
            .map(|answer| {
                answer.result.as_str().map(str::to_owned).ok_or_else(|| {
                    Error::new("request-store-integrity", "saved approval result absent")
                })
            })
            .transpose()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerInput {
    schema: u32,
    records: Vec<Request>,
    document: Option<Value>,
    id: Option<String>,
    pending: bool,
    now_ns: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredScope {
    kinds: Vec<String>,
    operations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NamedPreimage {
    id: String,
    #[serde(deserialize_with = "required_nullable")]
    token: Option<String>,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedInput {
    schema: u32,
    scope: DeclaredScope,
    preimages: Vec<NamedPreimage>,
    records: Vec<Request>,
    document: Option<Value>,
    id: Option<String>,
    pending: bool,
    now_ns: u64,
    publication: Option<Vec<Request>>,
}

struct TransactionPlan {
    input: OwnerInput,
    scope: Option<DeclaredScope>,
    preimages: Vec<NamedPreimage>,
    scoped_publication: Option<Vec<Request>>,
    bulk: bool,
}

impl TransactionPlan {
    const fn legacy(input: OwnerInput) -> Self {
        Self {
            input,
            scope: None,
            preimages: Vec::new(),
            scoped_publication: None,
            bulk: false,
        }
    }

    fn scoped(input: ScopedInput, bulk: bool) -> Self {
        Self {
            input: OwnerInput {
                schema: input.schema,
                records: input.records,
                document: input.document,
                id: input.id,
                pending: input.pending,
                now_ns: input.now_ns,
            },
            scope: Some(input.scope),
            preimages: input.preimages,
            scoped_publication: input.publication,
            bulk,
        }
    }
}

fn check_bulk_scope(input: &ScopedInput, action: &str, bulk: bool) -> Result<(), Error> {
    if bulk
        && (action != "rewrite-door"
            || input.scope.kinds.len() != 2
            || !input
                .scope
                .kinds
                .iter()
                .any(|kind| kind == "door-before-effect")
            || !input
                .scope
                .kinds
                .iter()
                .any(|kind| kind == "door-after-effect")
            || input.scope.operations.as_slice() != ["rewrite-door"])
    {
        return Err(failure("bulk door selection and operation"));
    }
    Ok(())
}

fn decode_scoped(input: &[u8], action: &str, bulk: bool) -> Result<ScopedInput, Error> {
    let value: Value = serde_json::from_slice(input).map_err(failure)?;
    let fields = [
        "schema",
        "scope",
        "preimages",
        "records",
        "document",
        "id",
        "pending",
        "now_ns",
        "publication",
    ];
    if !value.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
    }) {
        return Err(failure("scoped owner envelope fields"));
    }
    let input: ScopedInput = serde_json::from_value(value).map_err(failure)?;
    let allowed = [
        "file",
        "triage",
        "review",
        "adjudicate",
        "claim",
        "complete",
        "withdraw",
        "rewrite-door",
    ];
    if input.schema != 1
        || (action == "rewrite-door" && input.publication.is_none())
        || input.scope.kinds.is_empty()
        || input.scope.operations.is_empty()
        || input.scope.kinds.len() > kinds().len()
        || input.scope.operations.len() > allowed.len()
        || input
            .scope
            .kinds
            .iter()
            .any(|kind| !kinds().iter().any(|known| known.name == kind))
        || input
            .scope
            .operations
            .iter()
            .any(|operation| !allowed.contains(&operation.as_str()))
        || !input
            .scope
            .operations
            .iter()
            .any(|operation| operation == action)
        || input
            .scope
            .kinds
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.scope.kinds.len()
        || input
            .scope
            .operations
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.scope.operations.len()
        || (!bulk && input.preimages.len() > 4096)
        || input
            .preimages
            .iter()
            .map(|preimage| &preimage.id)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.preimages.len()
        || input.preimages.iter().any(|preimage| {
            !valid_id(&preimage.id)
                || preimage
                    .token
                    .as_ref()
                    .is_some_and(|token| !valid_id(token))
        })
    {
        return Err(failure("scoped owner envelope fields"));
    }
    check_bulk_scope(&input, action, bulk)?;
    Ok(input)
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_run(run: &str) -> bool {
    !run.is_empty()
        && run.len() <= 64
        && run
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && run
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn requested_ids(plan: &TransactionPlan) -> std::collections::BTreeSet<&str> {
    let mut ids = std::collections::BTreeSet::new();
    for row in &plan.input.records {
        ids.insert(row.id.as_str());
    }
    if let Some(id) = &plan.input.id {
        ids.insert(id.as_str());
    }
    if let Some(document) = &plan.input.document {
        if let Some(id) = document["id"].as_str() {
            ids.insert(id);
        }
        if let Some(items) = document["items"].as_array() {
            for item in items {
                if let Some(id) = item["id"].as_str() {
                    ids.insert(id);
                }
            }
        }
    }
    if let Some(candidates) = &plan.scoped_publication {
        for row in candidates {
            ids.insert(row.id.as_str());
        }
    }
    ids
}

fn decode(input: &[u8]) -> Result<OwnerInput, Error> {
    let value: Value = serde_json::from_slice(input).map_err(failure)?;
    let fields = ["schema", "records", "document", "id", "pending", "now_ns"];
    if !value.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
    }) {
        return Err(failure("owner envelope fields"));
    }
    let input: OwnerInput = serde_json::from_value(value).map_err(failure)?;
    if input.schema != 1 {
        return Err(failure("owner envelope schema"));
    }
    Ok(input)
}

fn merge(collection: &mut Collection, records: Vec<Request>) -> Result<(), Error> {
    let supplied = Collection {
        schema: 1,
        revision: 0,
        requests: records,
    };
    supplied.validate(&kinds())?;
    let mut positions = collection
        .requests
        .iter()
        .enumerate()
        .map(|(index, row)| (row.id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    for request in supplied.requests {
        if request.kind == "gateway-proposal" {
            let filed = Request::filed(
                request.id.clone(),
                request.kind.clone(),
                request.body.clone(),
                request.worker.clone(),
                request.run.clone(),
                request.filed_ns,
            );
            if request != filed {
                return Err(failure(
                    "gateway filing cannot supply a decision or service state",
                ));
            }
            if let Some(old) = positions
                .get(&request.id)
                .map(|index| collection.requests.get(*index).expect("indexed row"))
            {
                if old.body != request.body
                    || old.worker != request.worker
                    || old.run != request.run
                    || old.filed_ns != request.filed_ns
                {
                    return Err(Error::new("requests-conflict", &request.id));
                }
            } else {
                positions.insert(request.id.clone(), collection.requests.len());
                collection.requests.push(request);
            }
            continue;
        }
        if !matches!(
            request.kind.as_str(),
            "door-before-effect" | "door-after-effect"
        ) {
            return Err(failure("custody owner supplied a foreign kind"));
        }
        if let Some(old) = positions
            .get(&request.id)
            .map(|index| collection.requests.get_mut(*index).expect("indexed row"))
        {
            let mut comparison = request.clone();
            comparison.body = old.body.clone();
            comparison.waiter_gone = old.waiter_gone;
            if comparison != *old || (old.waiter_gone && !request.waiter_gone) {
                return Err(Error::new("requests-conflict", &request.id));
            }
            *old = request;
        } else {
            positions.insert(request.id.clone(), collection.requests.len());
            collection.requests.push(request);
        }
    }
    Ok(())
}

fn apply(collection: &mut Collection, action: &str, input: &OwnerInput) -> Result<Value, Error> {
    if action == "rewrite-door" {
        if input.pending
            || input.id.is_some()
            || input.document.is_some()
            || !input.records.is_empty()
        {
            return Err(failure("door rewrite envelope fields"));
        }
        collection.revision = collection
            .revision
            .checked_add(1)
            .ok_or_else(|| failure("revision exhausted"))?;
        return Ok(json!({"rewritten":true}));
    }
    if action == "file" {
        if input.pending
            || input.id.is_some()
            || input.document.is_some()
            || input
                .records
                .iter()
                .any(|row| row.kind != "gateway-proposal")
        {
            return Err(failure("gateway filing envelope fields"));
        }
        collection.revision = collection
            .revision
            .checked_add(1)
            .ok_or_else(|| failure("revision exhausted"))?;
        return Ok(json!({"filed":input.records.len()}));
    }
    if !matches!(action, "claim" | "complete" | "withdraw") {
        return crate::requests::apply(
            collection,
            action,
            input.document.as_ref(),
            input.id.as_deref(),
            input.pending,
            input.now_ns,
        );
    }
    if input.pending || input.id.is_some() {
        return Err(failure("service envelope fields"));
    }
    let document = input
        .document
        .as_ref()
        .ok_or_else(|| failure("service document absent"))?;
    let fields: &[&str] = match action {
        "claim" => &["schema", "id", "claim"],
        "complete" => &["schema", "id", "claim", "result"],
        _ => &["schema", "id"],
    };
    if document["schema"] != 1
        || !document.as_object().is_some_and(|object| {
            object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
        })
    {
        return Err(failure("service document fields"));
    }
    let id = document["id"]
        .as_str()
        .ok_or_else(|| failure("service id absent"))?;
    if !collection.requests.iter().any(|row| {
        row.id == id && matches!(row.kind.as_str(), "door-before-effect" | "gateway-proposal")
    }) {
        return Err(Error::new("requests-kind", id));
    }
    let result = match action {
        "claim" => {
            json!({"claimed":collection.claim(id, document["claim"].as_str().ok_or_else(|| failure("claim absent"))?)?})
        }
        "complete" => {
            collection.complete(
                id,
                document["claim"]
                    .as_str()
                    .ok_or_else(|| failure("claim absent"))?,
                document["result"].clone(),
            )?;
            json!({"completed":true})
        }
        _ => {
            collection.waiter_gone(id)?;
            json!({"waiter_gone":true})
        }
    };
    collection.revision = collection
        .revision
        .checked_add(1)
        .ok_or_else(|| failure("revision exhausted"))?;
    collection.validate(&kinds())?;
    Ok(result)
}

fn scoped_publication(next: &mut Collection, candidates: &[Request]) -> Result<(), Error> {
    let mut seen = std::collections::BTreeSet::new();
    let positions = next
        .requests
        .iter()
        .enumerate()
        .map(|(position, row)| (row.id.as_str().to_owned(), position))
        .collect::<BTreeMap<_, _>>();
    for candidate in candidates {
        if !seen.insert(&candidate.id) {
            return Err(failure("duplicate scoped publication"));
        }
        let current = positions
            .get(&candidate.id)
            .and_then(|position| next.requests.get_mut(*position))
            .ok_or_else(|| Error::new("requests-conflict", &candidate.id))?;
        if !matches!(
            current.kind.as_str(),
            "door-before-effect" | "door-after-effect"
        ) || current.body.get("source_id") != candidate.body.get("source_id")
        {
            return Err(Error::new("requests-conflict", &candidate.id));
        }
        let mut comparison = candidate.clone();
        comparison.body = current.body.clone();
        if comparison != *current {
            return Err(failure(
                "scoped publication changes the evaluated transition",
            ));
        }
        current.body = candidate.body.clone();
    }
    next.validate(&kinds())?;
    Ok(())
}

fn gateway_authority(
    journal: &Journal,
    caller: &CallerRole,
    action: &str,
    before: &Collection,
    next: &Collection,
) -> Result<(), Error> {
    let sources = by_id(before);
    for row in next
        .requests
        .iter()
        .filter(|row| row.kind == "gateway-proposal")
    {
        let old = sources.get(row.id.as_str()).copied();
        let judgement_changed = old.is_some_and(|old| {
            (matches!(action, "triage" | "review" | "adjudicate") && old != row)
                || old.decision != row.decision
                || old.review != row.review
                || old.review_history != row.review_history
        });
        if judgement_changed
            && (!caller.is_orchestrator()
                || caller
                    .entry()
                    .and_then(crate::role::RegistryEntry::state_root)
                    != journal.registered_root.as_deref()
                || row.body.get("loop_name").and_then(Value::as_str) != caller.loop_name())
        {
            return Err(Error::new("requests-authority", &row.id));
        }
    }
    Ok(())
}

// Callers supply collections admitted by the collection reader or evaluator.
fn by_id(collection: &Collection) -> BTreeMap<&str, &Request> {
    collection
        .requests
        .iter()
        .map(|row| (row.id.as_str(), row))
        .collect()
}

#[derive(Serialize)]
struct AnsweredRow<'a> {
    id: &'a str,
    token: Option<String>,
    record: Option<&'a Request>,
}

/// Bind canonical JSON bytes of a complete validated row with SHA-256.
///
/// The domain prefix is the ASCII bytes `superloop-request-preimage-v1` and a
/// zero byte. The journal's current validated row is the trusted comparison;
/// the caller's token grants no authority. A full digest protects this content
/// precondition against substitution as required by
/// (´[TOOLS-def:digests:binding]´) and
/// (´[TOOLS-rule:digests:full-digest-justification]´).
fn row_token(row: &Request) -> Result<String, Error> {
    let bytes =
        serde_json::to_vec(&serde_json::to_value(row).map_err(failure)?).map_err(failure)?;
    let mut digest = Sha256::new();
    digest.update(b"superloop-request-preimage-v1\0");
    digest.update(&bytes);
    let mut token = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(&mut token, "{byte:02x}").map_err(failure)?;
    }
    Ok(token)
}

fn answered<'a>(id: &'a str, row: Option<&'a Request>) -> Result<AnsweredRow<'a>, Error> {
    Ok(AnsweredRow {
        id,
        token: row.map(row_token).transpose()?,
        record: row,
    })
}

fn scoped_answer(
    scope: &DeclaredScope,
    preimages: &[NamedPreimage],
    sources: &BTreeMap<&str, &Request>,
    before: &Collection,
    next: &Collection,
    result: &Value,
) -> Result<Value, Error> {
    let named = preimages
        .iter()
        .map(|preimage| preimage.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let changed = next
        .requests
        .iter()
        .filter(|row| sources.get(row.id.as_str()).copied() != Some(*row))
        .map(|row| {
            if !named.contains(row.id.as_str()) || !scope.kinds.contains(&row.kind) {
                return Err(failure("scoped change exceeds named preimages or kinds"));
            }
            answered(&row.id, Some(row))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let before_rows = before
        .requests
        .iter()
        .filter(|row| named.contains(row.id.as_str()))
        .collect::<Vec<_>>();
    let before_tokens = preimages
        .iter()
        .map(|preimage| {
            let token = sources
                .get(preimage.id.as_str())
                .map(|row| row_token(row))
                .transpose()?;
            Ok(json!({"id":preimage.id,"token":token}))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(
        json!({"schema":1,"revision":next.revision,"before_rows":before_rows,"before_tokens":before_tokens,"rows":changed,"result":result}),
    )
}

fn bulk_answer(
    scope: &DeclaredScope,
    preimages: &[NamedPreimage],
    sources: &BTreeMap<&str, &Request>,
    before: &Collection,
    next: &Collection,
    result: &Value,
) -> Result<Value, Error> {
    let mut answer = scoped_answer(scope, preimages, sources, before, next, result)?;
    let selection = before
        .requests
        .iter()
        .filter(|row| {
            matches!(
                row.kind.as_str(),
                "door-before-effect" | "door-after-effect"
            )
        })
        .map(|row| answered(&row.id, Some(row)))
        .collect::<Result<Vec<_>, _>>()?;
    let object = answer
        .as_object_mut()
        .ok_or_else(|| failure("bulk answer object"))?;
    object.remove("before_rows");
    object.remove("before_tokens");
    object.insert(
        "selection".to_owned(),
        serde_json::to_value(selection).map_err(failure)?,
    );
    Ok(answer)
}

fn check_bulk_membership(saved: &Collection, preimages: &[NamedPreimage]) -> Result<(), Error> {
    let selected = saved
        .requests
        .iter()
        .filter(|row| {
            matches!(
                row.kind.as_str(),
                "door-before-effect" | "door-after-effect"
            )
        })
        .map(|row| row.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let named = preimages
        .iter()
        .map(|row| row.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if selected != named {
        return Err(Error::new(
            "requests-conflict",
            "bulk door membership changed",
        ));
    }
    Ok(())
}

fn check_bulk_size_with_caps(
    answer: &Value,
    published: &[u8],
    selected: usize,
    answer_cap: u64,
    replacement_cap: u64,
) -> Result<(), Error> {
    let answer_bytes = serde_json::to_vec(answer).map_err(failure)?.len();
    let replacement_bytes = published.len();
    if answer_bytes as u64 > answer_cap || replacement_bytes as u64 > replacement_cap {
        return Err(Error::new(
            "requests-bulk-size",
            format!(
                "selected={selected} answer bytes={answer_bytes} cap={answer_cap} replacement bytes={replacement_bytes} cap={replacement_cap}; no row changed"
            ),
        ));
    }
    Ok(())
}

fn check_bulk_size(answer: &Value, published: &[u8], selected: usize) -> Result<(), Error> {
    check_bulk_size_with_caps(
        answer,
        published,
        selected,
        request_core::OWNER_INPUT_CAP,
        request_core::COLLECTION_STORAGE_CAP,
    )
}

fn check_scoped_records(plan: &TransactionPlan) -> Result<(), Error> {
    if let Some(scope) = &plan.scope
        && plan
            .input
            .records
            .iter()
            .any(|row| !scope.kinds.contains(&row.kind))
    {
        return Err(failure("scoped records exceed declared kinds"));
    }
    Ok(())
}

fn check_scoped_ids(plan: &TransactionPlan) -> Result<(), Error> {
    if plan.scope.is_some() {
        let named = plan
            .preimages
            .iter()
            .map(|preimage| preimage.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if requested_ids(plan).iter().any(|id| !named.contains(id)) {
            return Err(failure("scoped request lacks a named preimage"));
        }
    }
    Ok(())
}

fn check_named_preimages(
    sources: &BTreeMap<&str, &Request>,
    preimages: &[NamedPreimage],
) -> Result<(), Error> {
    for preimage in preimages {
        let current = sources
            .get(preimage.id.as_str())
            .copied()
            .map(row_token)
            .transpose()?;
        if current != preimage.token {
            return Err(Error::new("requests-conflict", &preimage.id));
        }
    }
    Ok(())
}

fn permission_authority(
    journal: &Journal,
    caller: &CallerRole,
    before: &Collection,
    next: &Collection,
) -> Result<(), Error> {
    let sources = by_id(before);
    // Permission records stay behind the established caller and scope checks,
    // even when a door-owning process transports the transaction.
    for row in next
        .requests
        .iter()
        .filter(|row| row.kind == "permission-case")
    {
        if sources.get(row.id.as_str()).copied() != Some(row)
            && (!caller.is_orchestrator()
                || caller
                    .entry()
                    .and_then(crate::role::RegistryEntry::state_root)
                    != journal.registered_root.as_deref()
                || row.body.get("scope").and_then(Value::as_str) != Some("loop")
                || row.body.get("loop_name").and_then(Value::as_str) != caller.loop_name())
        {
            return Err(Error::new("requests-authority", &row.id));
        }
    }
    Ok(())
}

fn append_dispositions(
    published: &mut Vec<u8>,
    saved: &Collection,
    next: &Collection,
    caller: &CallerRole,
) -> Result<(), Error> {
    let sources = by_id(saved);
    for row in next
        .requests
        .iter()
        .filter(|row| row.kind == "permission-case" && row.decision.is_some())
    {
        if sources
            .get(row.id.as_str())
            .is_some_and(|old| old.decision.is_none())
        {
            published.extend(
                serde_json::to_vec(&super::requests::disposition(row, caller)?).map_err(failure)?,
            );
            published.push(b'\n');
        }
    }
    Ok(())
}

fn publication_bytes(
    bytes: &[u8],
    saved: &Collection,
    next: &Collection,
    caller: &CallerRole,
) -> Result<Vec<u8>, Error> {
    let mut published = super::requests::publication_base(bytes)?;
    append_dispositions(&mut published, saved, next, caller)?;
    published.extend(
        serde_json::to_vec(&json!({"schema":SNAPSHOT_SCHEMA,"collection":next}))
            .map_err(failure)?,
    );
    published.push(b'\n');
    Ok(published)
}

impl super::ReviewJournal {
    /// Read only named validated requests, including distinct absent answers.
    ///
    /// # Errors
    /// Refuses an invalid collection or duplicate and malformed identities.
    pub fn owner_rows(&self, ids: &[String]) -> Result<Value, Error> {
        if ids.len() > 4096
            || ids.iter().any(|id| !valid_id(id))
            || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
        {
            return Err(failure("named request identities"));
        }
        let collection = self.owner_read()?;
        let index = by_id(&collection);
        let rows = ids
            .iter()
            .map(|id| answered(id, index.get(id.as_str()).copied()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"schema":1,"revision":collection.revision,"rows":rows}))
    }

    /// Read the validated pending set without exporting terminal history.
    ///
    /// # Errors
    /// Refuses an invalid collection or a row that cannot be encoded.
    pub fn owner_pending(&self) -> Result<Value, Error> {
        let collection = self.owner_read()?;
        let rows = collection
            .requests
            .iter()
            .filter(|row| row.state.pending())
            .map(|row| answered(&row.id, Some(row)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"schema":1,"revision":collection.revision,"rows":rows}))
    }

    /// Return door requests for the named live run inventory only.
    ///
    /// # Errors
    /// Refuses malformed run selectors or an invalid stored collection.
    pub fn owner_door_rows(&self, runs: &[String]) -> Result<Value, Error> {
        if runs.len() > 512
            || runs.iter().any(|run| !valid_run(run))
            || runs.iter().collect::<std::collections::BTreeSet<_>>().len() != runs.len()
        {
            return Err(failure("door run selectors"));
        }
        let collection = self.owner_read()?;
        let selected = runs
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let rows = collection
            .requests
            .iter()
            .filter(|row| row.kind.starts_with("door-") && selected.contains(row.run.as_str()))
            .collect::<Vec<_>>();
        let tokens = rows
            .iter()
            .map(|row| row_token(row))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"schema":1,"revision":collection.revision,"rows":rows,"tokens":tokens}))
    }

    /// Return proposals for one gateway, optionally limited to pending rows.
    ///
    /// # Errors
    /// Refuses a malformed gateway identity or an invalid stored collection.
    pub fn owner_gateway_rows(
        &self,
        gateway_id: &str,
        loop_name: &str,
        pending_only: bool,
    ) -> Result<Value, Error> {
        if !valid_id(gateway_id) {
            return Err(failure("gateway identity"));
        }
        let collection = self.owner_read()?;
        let rows = collection
            .requests
            .iter()
            .filter(|row| {
                row.kind == "gateway-proposal"
                    && row.body.get("gateway_id").and_then(Value::as_str) == Some(gateway_id)
                    && row.body.get("loop_name").and_then(Value::as_str) == Some(loop_name)
                    && (!pending_only || row.state.pending())
            })
            .collect::<Vec<_>>();
        Ok(json!({"schema":1,"revision":collection.revision,"rows":rows}))
    }

    /// Return the complete door selection for one guarded run inspection.
    ///
    /// # Errors
    /// Refuses an invalid run, collection or answer exceeding the transport cap.
    pub fn owner_run_rows(&self, run: &str) -> Result<Value, Error> {
        if !valid_run(run) {
            return Err(failure("door run selector"));
        }
        let collection = self.owner_read()?;
        let rows = collection
            .requests
            .iter()
            .filter(|row| row.run == run && row.kind.starts_with("door-"))
            .collect::<Vec<_>>();
        let selected = rows.len();
        let answer = json!({"schema":1,"revision":collection.revision,"complete":true,
            "selected":selected,"rows":rows});
        let bytes = serde_json::to_vec(&answer).map_err(failure)?.len();
        if bytes as u64 > request_core::OWNER_INPUT_CAP {
            return Err(Error::new(
                "requests-run-size",
                format!(
                    "selected={} answer bytes={bytes} exceeds cap={}",
                    selected,
                    request_core::OWNER_INPUT_CAP
                ),
            ));
        }
        Ok(answer)
    }

    /// Return the door rows covered by an explicit history rewrite.
    ///
    /// # Errors
    /// Refuses an invalid stored collection or an unencodable row.
    pub fn owner_rewrite_rows(&self) -> Result<Value, Error> {
        let collection = self.owner_read()?;
        let rows = collection
            .requests
            .iter()
            .filter(|row| {
                matches!(
                    row.kind.as_str(),
                    "door-before-effect" | "door-after-effect"
                )
            })
            .map(|row| answered(&row.id, Some(row)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"schema":1,"revision":collection.revision,"rows":rows}))
    }

    /// Export the common record for its custody owner without modifying state.
    ///
    /// # Errors
    /// Refuses unsafe or inconsistent journal records.
    pub fn owner_read(&self) -> Result<Collection, Error> {
        super::requests::collection(&self.journal.request_bytes()?)
    }

    /// Preview one owner transaction without taking a write lock.
    ///
    /// # Errors
    /// Refuses the same invalid inputs and authority as a changing transaction.
    pub fn owner_preview(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
    ) -> Result<Value, Error> {
        self.journal.owner_transaction(caller, action, input)
    }

    /// Preview a named batch without taking the transaction lock.
    ///
    /// # Errors
    /// Refuses an invalid scope or domain transition; the commit checks named values.
    pub fn owner_scoped_preview(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
    ) -> Result<Value, Error> {
        self.journal
            .owner_scoped_transaction(caller, action, input, false)
    }

    /// Preview a complete selected door rewrite without taking the transaction lock.
    ///
    /// # Errors
    /// Refuses stale selected values, changed membership or invalid publication.
    pub fn owner_bulk_preview(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
    ) -> Result<Value, Error> {
        self.journal
            .owner_bulk_transaction(caller, action, input, false)
    }
}

impl Journal {
    /// Evaluate or publish a named batch with only affected rows in its answer.
    /// The request lock and the existing journal transaction remain the custody
    /// authority; scope restricts the requested work and grants no caller role.
    ///
    /// # Errors
    /// Refuses stale named preimages, undeclared changes, domain or authority
    /// failures and failed publication without changing any batch member.
    pub fn owner_scoped_transaction(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
        commit: bool,
    ) -> Result<Value, Error> {
        let plan = TransactionPlan::scoped(decode_scoped(input, action, false)?, false);
        self.owner_transaction_plan(caller, action, &plan, commit)
    }

    /// Preview or atomically apply a complete selected door rewrite.
    ///
    /// # Errors
    /// Refuses a changed selection, a stale selected row or any invalid or
    /// oversized replacement before writing the request collection.
    pub fn owner_bulk_transaction(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
        commit: bool,
    ) -> Result<Value, Error> {
        if input.len() as u64 > request_core::OWNER_INPUT_CAP {
            return Err(failure(format!(
                "bulk input bytes={} exceeds cap={}",
                input.len(),
                request_core::OWNER_INPUT_CAP
            )));
        }
        let plan = TransactionPlan::scoped(decode_scoped(input, action, true)?, true);
        self.owner_transaction_plan(caller, action, &plan, commit)
    }

    /// Preview the custody owner's common transaction without changing the store.
    ///
    /// # Errors
    /// Refuses unvalidated kinds and authority failures.
    pub fn owner_transaction(
        &self,
        caller: &CallerRole,
        action: &str,
        input: &[u8],
    ) -> Result<Value, Error> {
        let plan = TransactionPlan::legacy(decode(input)?);
        self.owner_transaction_plan(caller, action, &plan, false)
    }

    fn owner_transaction_plan(
        &self,
        caller: &CallerRole,
        action: &str,
        plan: &TransactionPlan,
        commit: bool,
    ) -> Result<Value, Error> {
        if self.scope != Scope::Loop || self.registered_root.is_none() {
            return Err(failure("owner transaction requires registered loop"));
        }
        let input = &plan.input;
        check_scoped_records(plan)?;
        let directory = self.request_directory()?;
        let _lock = if commit {
            request_core::transaction::require_publication(&directory)?;
            Some(super::request_lock::acquire(&directory, self)?)
        } else {
            None
        };
        let snapshot =
            request_core::transaction::snapshot(&directory, super::journal_filename(self.scope))?;
        let bytes = snapshot
            .as_ref()
            .map(request_core::transaction::Snapshot::bytes)
            .unwrap_or_default();
        let saved = super::requests::collection(bytes)?;
        let sources = by_id(&saved);
        if plan.bulk {
            check_bulk_membership(&saved, &plan.preimages)?;
        }
        // A scoped preview answers the current named tokens; only publication
        // treats them as preconditions. Bulk previews retain their complete
        // selected preimage check along with the membership check above.
        if commit || plan.bulk {
            check_named_preimages(&sources, &plan.preimages)?;
        }
        let mut before = saved.clone();
        merge(&mut before, input.records.clone())?;
        let mut next = before.clone();
        let result = apply(&mut next, action, input)?;
        if action == "file" && before == saved {
            next.revision = saved.revision;
        }
        if let Some(candidates) = &plan.scoped_publication {
            scoped_publication(&mut next, candidates)?;
        }
        check_scoped_ids(plan)?;
        gateway_authority(self, caller, action, &before, &next)?;
        permission_authority(self, caller, &before, &next)?;
        if commit && matches!(action, "status" | "list") {
            return Err(failure("read command cannot commit"));
        }
        let answer = if let Some(scope) = &plan.scope {
            if plan.bulk {
                bulk_answer(scope, &plan.preimages, &sources, &before, &next, &result)?
            } else {
                scoped_answer(scope, &plan.preimages, &sources, &before, &next, &result)?
            }
        } else {
            json!({"schema":1,"before":before,"collection":next,"result":result})
        };
        let published = if plan.bulk || (commit && next != saved) {
            Some(publication_bytes(bytes, &saved, &next, caller)?)
        } else {
            None
        };
        if plan.bulk {
            check_bulk_size(
                &answer,
                published
                    .as_deref()
                    .ok_or_else(|| failure("bulk publication absent"))?,
                plan.preimages.len(),
            )?;
        }
        if commit && next != saved {
            let mut transaction = Transaction::open(
                &directory,
                super::journal_filename(self.scope),
                ".requests-transaction.lock",
            )?;
            if !transaction.matches_snapshot(&snapshot) {
                return Err(failure("journal identity changed under owner lock"));
            }
            transaction.replace(
                published
                    .as_deref()
                    .ok_or_else(|| failure("changed publication absent"))?,
            )?;
        }
        Ok(answer)
    }
}

/// The directory that holds the journal fixtures.
#[cfg(all(test, unix))]
pub(super) fn fixture_base() -> std::path::PathBuf {
    std::env::temp_dir()
}

/// The directory that holds the journal fixtures, in its plain form. A state root is refused
/// under a link, a short name or a verbatim prefix.
#[cfg(all(test, windows))]
pub(super) fn fixture_base() -> std::path::PathBuf {
    let base = std::env::temp_dir()
        .canonicalize()
        .expect("temporary directory");
    crate::role::local_path(&base).expect("local temporary directory")
}

#[cfg(test)]
#[path = "owner_index_tests.rs"]
mod index_tests;

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // Fixture JSON has fixed fields and an absent one must fail visibly.
mod addressed_tests {
    #[cfg(unix)]
    use super::super::{approval_consumed_value, requests::disposition};
    use super::*;
    #[cfg(unix)]
    use std::fs::File;
    #[cfg(unix)]
    use std::io::Read as _;
    #[cfg(unix)]
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(windows)]
    use superloop_cli_common::platform::{
        access::{AccessPolicy, create_dir_with},
        dir::Dir,
        identity::Principal,
    };

    fn routed_door(command: &str, document: &Value) -> Result<ValidatedServiceEnvelope, Error> {
        let id = "a".repeat(64);
        let envelope = json!({"schema":1,"command":command,"operation_id":"1".repeat(32),
            "preimages":{id.clone():{"id":id}},"document":document});
        ValidatedServiceEnvelope::parse(&serde_json::to_vec(&envelope).expect("fixture bytes"))
    }

    /// ´test:unit:routed-door-forms-and-kinds-are-closed´
    #[test]
    fn routed_door_forms_and_kinds_are_closed() {
        let id = "a".repeat(64);
        let claim = json!({"schema":1,"id":id,"claim":"executor"});
        let effect = json!({"schema":1,"id":id,"claim":"executor","result":{}});
        let withdraw = json!({"schema":1,"id":id,"effect":{}});
        let reply = json!({"schema":1,"id":id,"final_write":"unknown"});
        assert!(routed_door("withdraw", &json!({"schema":1,"id":id,"effect":"text"})).is_err());
        for (command, document, allowed, denied) in [
            ("claim", claim, "door-before-effect", "door-after-effect"),
            (
                "effect",
                effect.clone(),
                "door-after-effect",
                "gateway-proposal",
            ),
            (
                "withdraw",
                withdraw,
                "door-before-effect",
                "door-after-effect",
            ),
            ("reply", reply, "door-after-effect", "gateway-proposal"),
        ] {
            let parsed = routed_door(command, &document).expect("routed form");
            assert!(parsed.command.action().accepts_kind(allowed));
            assert!(!parsed.command.action().accepts_kind(denied));
            let mut extra = document.clone();
            extra["unexpected"] = json!(true);
            assert!(routed_door(command, &extra).is_err());
            let mut missing = document;
            missing.as_object_mut().expect("object").remove("id");
            assert!(routed_door(command, &missing).is_err());
        }
        let mut null_claim = effect;
        null_claim["claim"] = Value::Null;
        let parsed = routed_door("effect", &null_claim).expect("nullable claim");
        assert!(parsed.command.claim_matches_kind("door-after-effect"));
        assert!(!parsed.command.claim_matches_kind("door-before-effect"));
        let parsed = routed_door(
            "effect",
            &json!({"schema":1,"id":id,"claim":"executor","result":{}}),
        )
        .expect("claimed effect");
        assert!(parsed.command.claim_matches_kind("door-before-effect"));
        assert!(!parsed.command.claim_matches_kind("door-after-effect"));
    }

    /// ´test:unit:routed-door-reply-and-claim-refuse-null-and-reserved-forms´
    #[test]
    fn routed_door_reply_and_claim_refuse_null_and_reserved_forms() {
        let id = "a".repeat(64);
        let reply = json!({"schema":1,"id":id,"final_write":"failed"});
        assert!(routed_door("reply", &reply).is_ok());
        let mut route = reply;
        route["workspace_route"] = json!({"receipt_ms":0});
        assert!(routed_door("reply", &route).is_ok());
        route["workspace_route"] = Value::Null;
        assert!(routed_door("reply", &route).is_err());
        assert!(
            routed_door(
                "claim",
                &json!({"schema":1,"id":id,"claim":"departed:owner"})
            )
            .is_err()
        );
        assert!(
            routed_door(
                "effect",
                &json!({"schema":1,"id":id,"claim":"departed:owner","result":{}})
            )
            .is_err()
        );
        let raw = format!(
            "{{\"schema\":1,\"command\":\"claim\",\"operation_id\":\"{}\",\"preimages\":{{\"{}\":{{\"id\":\"{}\"}}}},\"document\":{{\"schema\":1,\"id\":\"{}\",\"claim\":\"one\",\"claim\":\"two\"}}}}",
            "1".repeat(32),
            id,
            id,
            id
        );
        assert!(ValidatedServiceEnvelope::parse(raw.as_bytes()).is_err());
        for preimages in [
            format!("{{\"{id}\":{{\"id\":\"{id}\"}},\"{id}\":{{\"id\":\"{id}\"}}}}"),
            format!("{{\"{id}\":{{\"id\":\"{id}\",\"id\":\"{id}\"}}}}"),
        ] {
            let raw = format!(
                "{{\"schema\":1,\"command\":\"claim\",\"operation_id\":\"{}\",\"preimages\":{},\"document\":{{\"schema\":1,\"id\":\"{}\",\"claim\":\"one\"}}}}",
                "1".repeat(32),
                preimages,
                id
            );
            assert!(ValidatedServiceEnvelope::parse(raw.as_bytes()).is_err());
        }
    }

    /// ´test:unit:service-stage-documents-are-closed-before-staging´
    #[test]
    fn service_stage_documents_are_closed_before_staging() {
        let id = "a".repeat(64);
        let claim = json!({"schema":1,"id":id,"claim":"claim-one"});
        let gateway = ValidatedServiceCommand::parse(ServiceAction::GatewayClaim, &claim)
            .expect("closed gateway claim");
        assert_eq!(gateway.id(), id);
        assert_eq!(gateway.claim(), Some("claim-one"));
        assert!(gateway.result().is_none());
        assert_eq!(gateway.action(), ServiceAction::GatewayClaim);

        let mut extra = claim.clone();
        extra["unexpected"] = json!(true);
        assert!(ValidatedServiceCommand::parse(ServiceAction::GatewayClaim, &extra).is_err());
        let empty_claim = json!({"schema":1,"id":id,"claim":" "});
        assert!(ValidatedServiceCommand::parse(ServiceAction::GatewayClaim, &empty_claim).is_err());
        let bad_result = json!({"schema":1,"id":id,"claim":"claim-one","result":"text"});
        assert!(
            ValidatedServiceCommand::parse(ServiceAction::GatewayComplete, &bad_result).is_err()
        );
        let withdrawal = json!({"schema":1,"id":id});
        assert!(
            ValidatedServiceCommand::parse(ServiceAction::GatewayWithdraw, &withdrawal).is_ok()
        );
        let door_withdrawal = json!({"schema":1,"id":id,"effect":{"state":"refused"}});
        let door_command =
            ValidatedServiceCommand::parse(ServiceAction::DoorWithdraw, &door_withdrawal)
                .expect("closed door withdrawal");
        assert_eq!(door_command.document(), &door_withdrawal);
        assert!(ValidatedServiceCommand::parse(ServiceAction::DoorWithdraw, &withdrawal).is_err());
        let mut reply = json!({"schema":1,"id":id});
        reply
            .as_object_mut()
            .expect("door reply")
            .insert("final_write".to_owned(), json!("succeeded-locally"));
        assert!(ValidatedServiceCommand::parse(ServiceAction::DoorReply, &reply).is_ok());
        let mut bad_reply = reply;
        bad_reply["final_write"] = json!("peer-received");
        assert!(ValidatedServiceCommand::parse(ServiceAction::DoorReply, &bad_reply).is_err());
        assert_eq!(
            service_staging_available(ServiceAction::DoorClaim)
                .expect_err("door calculation absent")
                .class,
            "request-store-unavailable"
        );
        assert_eq!(
            service_staging_available(ServiceAction::DoorEffect)
                .expect_err("door calculation absent")
                .class,
            "request-store-unavailable"
        );
        assert_eq!(
            service_staging_available(ServiceAction::DoorReply)
                .expect_err("door reply validator absent")
                .class,
            "request-store-unavailable"
        );
        assert!(service_staging_available(ServiceAction::GatewayClaim).is_ok());

        let mut preimages = serde_json::Map::new();
        preimages.insert(id.clone(), json!({"id":id}));
        let envelope = json!({"schema":1,"command":"gateway-claim",
            "operation_id":"1".repeat(32),"preimages":preimages,"document":claim});
        let bytes = serde_json::to_vec(&envelope).expect("closed envelope bytes");
        let parsed = ValidatedServiceEnvelope::parse(&bytes).expect("closed envelope");
        assert_eq!(parsed.command.action(), ServiceAction::GatewayClaim);
        assert!(parsed.expected.is_object());
        let mut extra = envelope;
        extra["unexpected"] = json!(true);
        assert!(
            ValidatedServiceEnvelope::parse(
                &serde_json::to_vec(&extra).expect("extra field bytes")
            )
            .is_err()
        );

        let claimed = StagedServiceAnswer::claimed(true);
        assert!(claimed.newly_acquired);
        assert_eq!(claimed.result.into_value(), json!({"claimed":true}));
        let completed = StagedServiceAnswer::completed();
        assert!(!completed.newly_acquired);
        assert_eq!(completed.result.into_value(), json!({"completed":true}));
        let withdrawn = StagedServiceAnswer::waiter_gone();
        assert!(!withdrawn.newly_acquired);
        assert_eq!(withdrawn.result.into_value(), json!({"waiter_gone":true}));
    }

    struct UnreachedService;

    impl ServiceStager for UnreachedService {
        fn stage_service(
            &self,
            _: &mut OwnerStage<'_, '_>,
            _: &ValidatedServiceCommand,
            _: Option<&CheckedRequest>,
        ) -> Result<StagedServiceAnswer, Error> {
            panic!("a refused service command must not reach staging")
        }
    }

    #[cfg(unix)]
    struct StageProbe<'a> {
        other_id: Option<&'a str>,
        omit_withdrawal: bool,
        false_claim: bool,
    }

    #[cfg(unix)]
    impl ServiceStager for StageProbe<'_> {
        fn stage_service(
            &self,
            stage: &mut OwnerStage<'_, '_>,
            _: &ValidatedServiceCommand,
            before: Option<&CheckedRequest>,
        ) -> Result<StagedServiceAnswer, Error> {
            let before = before.expect("checked named row");
            let mut next = checked_request(before)?;
            if !self.omit_withdrawal {
                next.mark_waiter_gone();
            }
            if let Some(other_id) = self.other_id {
                next.id = other_id.to_owned();
            }
            stage.stage_current(Some(before), &next, None)?;
            Ok(if self.false_claim {
                StagedServiceAnswer::claimed(true)
            } else {
                StagedServiceAnswer::waiter_gone()
            })
        }
    }

    #[cfg(unix)]
    struct SwallowedStageRefusal;

    #[cfg(unix)]
    impl ServiceStager for SwallowedStageRefusal {
        fn stage_service(
            &self,
            stage: &mut OwnerStage<'_, '_>,
            _: &ValidatedServiceCommand,
            before: Option<&CheckedRequest>,
        ) -> Result<StagedServiceAnswer, Error> {
            let before = before.expect("checked named row");
            let mut next = checked_request(before)?;
            next.mark_waiter_gone();
            stage.stage_current(Some(before), &next, None)?;
            let suppressed = stage.stage_current(Some(before), &next, None);
            assert_eq!(
                suppressed.expect_err("second stage must refuse").class,
                "request-store-conflict"
            );
            Ok(StagedServiceAnswer::waiter_gone())
        }
    }

    #[cfg(unix)]
    struct ExtraDecidedRow<'a> {
        other_id: &'a str,
        caller: &'a CallerRole,
    }

    #[cfg(unix)]
    impl ServiceStager for ExtraDecidedRow<'_> {
        fn stage_service(
            &self,
            stage: &mut OwnerStage<'_, '_>,
            _: &ValidatedServiceCommand,
            before: Option<&CheckedRequest>,
        ) -> Result<StagedServiceAnswer, Error> {
            let other = stage
                .request(self.other_id)?
                .ok_or_else(|| Error::new("requests-unknown-id", self.other_id))?;
            let mut unrelated = checked_request(&other)?;
            unrelated.mark_waiter_gone();
            stage.stage_decided(&other, &unrelated, self.caller)?;
            let before = before.expect("checked named row");
            let mut next = checked_request(before)?;
            next.mark_waiter_gone();
            stage.stage_current(Some(before), &next, None)?;
            Ok(StagedServiceAnswer::waiter_gone())
        }
    }

    #[cfg(unix)]
    struct ServiceDomains;

    #[cfg(unix)]
    impl NestedSchemas for ServiceDomains {
        fn kind(&self, name: &str) -> Option<bool> {
            EmptyDomains.kind(name)
        }

        fn valid(&self, domain: DomainValue<'_>, value: &Value) -> bool {
            match domain {
                DomainValue::OperationDocument {
                    command: "gateway-withdraw",
                } => value.is_object(),
                DomainValue::OperationResult {
                    command: "gateway-withdraw",
                } => value.as_object().is_some_and(|result| {
                    result.contains_key("result") && result.contains_key("rows")
                }),
                _ => EmptyDomains.valid(domain, value),
            }
        }

        fn body(&self, kind: &str, body: &Value) -> bool {
            EmptyDomains.body(kind, body)
        }

        fn answer(&self, kind: &str, body: &Value, answer: &Value) -> bool {
            EmptyDomains.answer(kind, body, answer)
        }

        fn door_class(&self, kind: &str, body: &Value) -> Option<String> {
            EmptyDomains.door_class(kind, body)
        }
    }

    /// ´test:unit:service-stage-confines-the-named-row-and-engine-transition´
    #[cfg(unix)]
    #[test]
    fn service_stage_confines_the_named_row_and_engine_transition() {
        let (directory, review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = &ids[1];
        let command = ValidatedServiceCommand::parse(
            ServiceAction::GatewayWithdraw,
            &json!({"schema":1,"id":id}),
        )
        .expect("closed withdrawal");
        let operation = "c".repeat(32);
        for probe in [
            StageProbe {
                other_id: Some(&ids[2]),
                omit_withdrawal: false,
                false_claim: false,
            },
            StageProbe {
                other_id: None,
                omit_withdrawal: true,
                false_claim: false,
            },
            StageProbe {
                other_id: None,
                omit_withdrawal: false,
                false_claim: true,
            },
        ] {
            let mut write = store
                .begin_mutation_until(
                    &domains,
                    Instant::now() + Duration::from_secs(30),
                    Duration::from_millis(10),
                )
                .expect("fixture mutation");
            let before = write.request(id).expect("checked row").expect("named row");
            let mut stage = OwnerStage::new(&mut write, &operation);
            assert_eq!(
                stage
                    .stage_service(&probe, &command, Some(&before))
                    .expect_err("wrong stage must refuse")
                    .class,
                "request-store-conflict"
            );
        }
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let before = write.request(id).expect("checked row").expect("named row");
        let mut stage = OwnerStage::new(&mut write, &operation);
        let answer = stage
            .stage_service(
                &StageProbe {
                    other_id: None,
                    omit_withdrawal: false,
                    false_claim: false,
                },
                &command,
                Some(&before),
            )
            .expect("engine transition accepted");
        assert!(stage.has_staged(id));
        assert!(!answer.newly_acquired);
        drop(stage);
        drop(write);
        assert_eq!(
            ask(&review, &json!({"schema":1,"query":"rows","ids":[id]}))
                .expect("uncommitted change absent")["rows"][0]["record"]["current"]["waiter_gone"],
            false
        );
    }

    /// ´test:unit:service-stage-refuses-a-suppressed-error-after-a-write´
    #[cfg(unix)]
    #[test]
    fn service_stage_refuses_a_suppressed_error_after_a_write() {
        let (directory, review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = &ids[1];
        let command = ValidatedServiceCommand::parse(
            ServiceAction::GatewayWithdraw,
            &json!({"schema":1,"id":id}),
        )
        .expect("closed withdrawal");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let before = write.request(id).expect("checked row").expect("named row");
        let operation = "d".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        assert_eq!(
            stage
                .stage_service(&SwallowedStageRefusal, &command, Some(&before))
                .expect_err("suppressed stage error must refuse")
                .class,
            "request-store-conflict"
        );
        drop(stage);
        drop(write);
        assert_eq!(
            ask(&review, &json!({"schema":1,"query":"rows","ids":[id]}))
                .expect("uncommitted change absent")["rows"][0]["record"]["current"]["waiter_gone"],
            false
        );
    }

    /// ´test:unit:service-stage-refuses-an-extra-decided-row´
    #[cfg(unix)]
    #[test]
    fn service_stage_refuses_an_extra_decided_row() {
        let (directory, review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let command = ValidatedServiceCommand::parse(
            ServiceAction::GatewayWithdraw,
            &json!({"schema":1,"id":ids[1]}),
        )
        .expect("closed withdrawal");
        let caller = addressed_caller(directory.path());
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let before = write
            .request(&ids[1])
            .expect("checked row")
            .expect("named row");
        let operation = "c".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        let error = stage
            .stage_service(
                &ExtraDecidedRow {
                    other_id: &ids[2],
                    caller: &caller,
                },
                &command,
                Some(&before),
            )
            .expect_err("an additional decided row must refuse the service stage");
        assert_eq!(error.class, "request-store-conflict");
        drop(stage);
        drop(write);
        let answer = ask(
            &review,
            &json!({"schema":1,"query":"rows","ids":[ids[1],ids[2]]}),
        )
        .expect("uncommitted changes absent");
        assert_eq!(answer["rows"][0]["record"]["current"]["waiter_gone"], false);
        assert_eq!(answer["rows"][1]["record"]["current"]["waiter_gone"], false);
    }

    /// ´test:unit:service-stage-refuses-an-unnecessary-departed-row-rewrite´
    #[cfg(unix)]
    #[test]
    fn service_stage_refuses_an_unnecessary_departed_row_rewrite() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = &ids[1];
        let command = ValidatedServiceCommand::parse(
            ServiceAction::GatewayWithdraw,
            &json!({"schema":1,"id":id}),
        )
        .expect("closed withdrawal");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("departure mutation");
        let before = write
            .request(id)
            .expect("checked row")
            .expect("gateway row");
        let mut departed = checked_request(&before).expect("domain row");
        departed.mark_waiter_gone();
        stage_current_change(&mut write, Some(&before), &departed, &"b".repeat(32), None)
            .expect("stage departure");
        write.commit().expect("commit departure");

        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("retry mutation");
        let already_departed = write
            .request(id)
            .expect("checked row")
            .expect("gateway row");
        assert_eq!(already_departed.current["waiter_gone"], true);
        let operation = "c".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        let error = stage
            .stage_service(
                &StageProbe {
                    other_id: None,
                    omit_withdrawal: false,
                    false_claim: false,
                },
                &command,
                Some(&already_departed),
            )
            .expect_err("unchanged row must not be rewritten");
        assert_eq!(error.class, "request-store-conflict");
        assert!(!stage.has_staged(id));
    }

    /// ´test:unit:addressed-service-checks-gateway-binding-before-staging´
    #[cfg(unix)]
    #[test]
    fn addressed_service_checks_gateway_binding_before_staging() {
        let (directory, review, ids) = populated_owner(0);
        let entry = format!(
            "LOOP_NAME=another-loop\nLOOP_CWD=/workspace/project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
            directory.path().display()
        );
        let entries = BTreeMap::from([("another-loop.env".to_owned(), entry.into_bytes())]);
        let registry = crate::parse_registry(b"another-loop.env\n", &entries);
        let loop_entry = &registry.entries()[0];
        let caller = crate::role::resolve_role(
            Some(&registry),
            0,
            "main",
            "/workspace/project",
            None,
            false,
        );
        assert!(caller.entry().is_some());
        let id = &ids[1];
        let selected = ask(&review, &json!({"schema":1,"query":"rows","ids":[id]}))
            .expect("checked gateway row");
        let preimage = selected["rows"][0]["record"]["current"].clone();
        let preimages = BTreeMap::from([(id.clone(), preimage)]);
        let envelope = json!({"schema":1,"command":"gateway-claim",
            "operation_id":"2".repeat(32),"preimages":preimages,
            "document":{"schema":1,"id":id,"claim":"claim-one"}});
        let result = review.addressed_gateway_service(
            &caller,
            loop_entry,
            &EmptyDomains,
            &serde_json::to_vec(&envelope).expect("closed service envelope"),
            Instant::now() + Duration::from_secs(30),
            |_| Ok(()),
        );
        assert_eq!(
            result.expect_err("foreign gateway binding").class,
            "requests-authority"
        );
    }

    /// ´test:unit:addressed-service-refuses-an-unmatched-caller-before-replay´
    #[cfg(unix)]
    #[test]
    fn addressed_service_refuses_an_unmatched_caller_before_replay() {
        let (directory, review, ids) = populated_owner(0);
        let entry = format!(
            "LOOP_NAME=alpha\nLOOP_CWD=/workspace/project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
            directory.path().display()
        );
        let entries = BTreeMap::from([("alpha.env".to_owned(), entry.into_bytes())]);
        let registry = crate::parse_registry(b"alpha.env\n", &entries);
        let caller = crate::role::resolve_role(
            Some(&registry),
            0,
            "main",
            "/workspace/project",
            None,
            false,
        );
        let id = &ids[1];
        let selected = ask(&review, &json!({"schema":1,"query":"rows","ids":[id]}))
            .expect("checked gateway row");
        let preimage = selected["rows"][0]["record"]["current"].clone();
        let preimages = BTreeMap::from([(id.clone(), preimage)]);
        let envelope = json!({"schema":1,"command":"gateway-withdraw",
            "operation_id":"2".repeat(32),"preimages":preimages,
            "document":{"schema":1,"id":id}});
        let input = serde_json::to_vec(&envelope).expect("closed service envelope");
        let first = review
            .addressed_service(
                &caller,
                &registry.entries()[0],
                &ServiceDomains,
                &input,
                &StageProbe {
                    other_id: None,
                    omit_withdrawal: false,
                    false_claim: false,
                },
                Instant::now() + Duration::from_secs(30),
                |_| Ok(()),
            )
            .expect("registered caller commits the outcome");
        assert_eq!(first["replayed"], false);
        let error = review
            .addressed_service(
                &CallerRole::Unknown,
                &registry.entries()[0],
                &ServiceDomains,
                &input,
                &UnreachedService,
                Instant::now() + Duration::from_secs(30),
                |_| Ok(()),
            )
            .expect_err("unmatched caller must refuse before saved outcome replay");
        assert_eq!(error.class, "requests-authority");
    }

    fn permission_source() -> Value {
        json!({
            "schema":2,"event":"escalated","event_id":"event-one",
            "recorded_at":"2026-09-03T00:00:00.000000000Z","tool_use_id":"use-one",
            "request_digest":super::super::request_digest("Bash", "/workspace/project", "printf one"),"tool":"Bash","cwd":"/workspace/project",
            "command":"printf one","classification":"suspicious","reason":"fixture",
            "scope":"loop","mode":"enforce","would_be_decision":"deny",
            "emitted_decision":"deny","general_rubric_digest":"b".repeat(64),
            "owner_rubric_digest":null,"domain_rubric_digest":null,
            "role":"orchestrator","loop_name":"loop-one","stale_session":false,
            "model_status":"success","wall_ms":0,"model_wall_ms":0
        })
    }

    /// ´test:unit:permission-evidence-interprets-checked-journal-correlations´
    #[test]
    fn permission_evidence_interprets_checked_journal_correlations() {
        let domains = PermissionEvidence {
            nested: &EmptyDomains,
        };
        let source = permission_source();
        assert!(domains.valid(DomainValue::PermissionJournal, &source));
        let escalation = domains
            .permission_escalation(&source)
            .expect("checked escalation")
            .expect("escalation interpretation");
        assert_eq!(escalation.event_id, "event-one");
        assert_eq!(
            escalation.canonical_request_id,
            request_core::request_id(b"event-one")
        );

        let mut disposition = source.clone();
        disposition["event"] = json!("disposition");
        disposition["outcome"] = json!("adjudicated-approved");
        disposition["adjudicator_role"] = json!("orchestrator");
        disposition["adjudicator_loop_name"] = json!("loop-one");
        disposition["source_scope"] = json!("loop");
        assert!(domains.valid(DomainValue::PermissionJournal, &disposition));
        assert_eq!(
            domains
                .permission_followup(&disposition)
                .expect("checked disposition")
                .map(|followup| followup.kind),
            Some(PermissionFollowupKind::Disposition { eligible: true })
        );
        assert!(
            domains
                .permission_correlates(&source, &disposition, None)
                .is_ok()
        );

        let mut consumption = source.clone();
        consumption["event"] = json!("approval-consumed");
        consumption["classification"] = json!("routine-superloop");
        consumption["model_status"] = json!("journal-approval");
        consumption["source_scope"] = json!("loop");
        assert!(domains.valid(DomainValue::PermissionJournal, &consumption));
        assert_eq!(
            domains
                .permission_followup(&consumption)
                .expect("checked consumption")
                .map(|followup| followup.kind),
            Some(PermissionFollowupKind::Consumption)
        );
        assert!(
            domains
                .permission_correlates(&source, &disposition, Some(&consumption))
                .is_ok()
        );
        disposition["tool"] = json!("another-tool");
        assert!(
            domains
                .permission_correlates(&source, &disposition, None)
                .is_err()
        );
    }

    /// ´test:unit:permission-evidence-commits-a-canonical-initial-source´
    #[cfg(unix)]
    #[test]
    fn permission_evidence_commits_a_canonical_initial_source() {
        let (directory, review) = empty_owner();
        let root = File::open(directory.path()).expect("registered descriptor");
        let source = permission_source();
        let id = request_core::request_id(b"event-one");
        let filed_ns = request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z")
            .expect("canonical fixture time");
        let request = Request::filed(
            id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            filed_ns,
        );
        assert_eq!(
            review.addressed_change(
                &addressed_caller(directory.path()),
                &ChangeDomains,
                AddressedChange::File(&request),
                &BTreeMap::new(),
                &"c".repeat(32),
                Instant::now() + Duration::from_secs(30),
                |_| Ok(()),
            ),
            Ok(json!({"filed":1}))
        );
        let read = request_core::serial::open_read_only(&root).expect("checked reader");
        let saved = read
            .request(
                &id,
                &kinds(),
                &ChangeDomains,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("checked source")
            .expect("filed source");
        assert_eq!(saved.body, source);
        assert_eq!(saved.current["run"], "event-one");
    }

    /// ´test:unit:addressed-owner-requires-a-registered-orchestrator´
    #[cfg(unix)]
    #[test]
    fn addressed_owner_requires_a_registered_orchestrator() {
        let (directory, review) = empty_owner();
        let door = Request::filed(
            "a".repeat(64),
            "door-after-effect".to_owned(),
            json!({"source_id":"R:1","record":{"id":"R:1"}}),
            "worker".to_owned(),
            "R".to_owned(),
            1,
        );
        let due = Instant::now() + Duration::from_secs(30);
        let refusal = review
            .addressed_change(
                &CallerRole::Unknown,
                &ChangeDomains,
                AddressedChange::File(&door),
                &BTreeMap::new(),
                &"7".repeat(32),
                due,
                |_| Ok(()),
            )
            .expect_err("the direct owner command requires an orchestrator even for a door row");
        assert_eq!(refusal.class, "requests-permission");
        let source = permission_source();
        let permission = Request::filed(
            request_core::request_id(b"event-one"),
            "permission-case".to_owned(),
            source,
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let refusal = review
            .addressed_change(
                &CallerRole::Unknown,
                &ChangeDomains,
                AddressedChange::File(&permission),
                &BTreeMap::new(),
                &"8".repeat(32),
                due,
                |_| Ok(()),
            )
            .expect_err("permission filing also needs the registered orchestrator");
        assert_eq!(refusal.class, "requests-permission");
        let root = File::open(directory.path()).expect("registered descriptor");
        assert_eq!(
            request_core::serial::open(&root)
                .expect("store")
                .generation(),
            Ok(0)
        );
    }

    #[cfg(unix)]
    fn approved_owner() -> (FixtureRoot, super::super::ReviewJournal, CallerRole, String) {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let source = permission_source();
        let id = request_core::request_id(b"event-one");
        let filed = Request::filed(
            id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let due = || Instant::now() + Duration::from_secs(30);
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &"d".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("canonical source filing");
        let root = File::open(directory.path()).expect("registered descriptor");
        let current = request_core::serial::open_read_only(&root)
            .expect("checked reader")
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked source")
            .expect("source row")
            .current;
        let triage = json!({"schema":1,"items":[{"id":id,"decision":{
            "answer":{"outcome":"adjudicated-approved",
                "request_digest":source["request_digest"]},"reason":"approved"}}]});
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &BTreeMap::from([(id.clone(), current)]),
                &"e".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("decision and approval member");
        (directory, review, caller, id)
    }

    /// ´test:unit:addressed-audit-filing-without-approval-is-empty´
    #[cfg(unix)]
    #[test]
    fn addressed_audit_filing_without_approval_is_empty() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let source = permission_source();
        let filed = Request::filed(
            request_core::request_id(b"event-one"),
            "permission-case".to_owned(),
            source,
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let due = || Instant::now() + Duration::from_secs(30);
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &"d".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("filing without an approval");
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review.addressed_audit_approval(&audit, &ChangeDomains, due()),
            Ok(None)
        );
    }

    /// ´test:unit:addressed-approval-without-store-grants-nothing´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_without_store_grants_nothing() {
        let directory = FixtureRoot::new();
        let journal = Journal::from_registered_root(directory.path(), Scope::Loop)
            .expect("registered root without store");
        let descriptor = journal.root_descriptor().expect("registered descriptor");
        let review = Journal::from_registered_descriptor_for_review(
            descriptor,
            directory.path(),
            Scope::Loop,
        );
        let caller = addressed_caller(directory.path());
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        let use_request = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let due = Instant::now() + Duration::from_secs(30);
        assert_eq!(
            review.addressed_audit_approval(&audit, &ChangeDomains, due),
            Ok(None)
        );
        assert_eq!(
            review.addressed_consume_approval(
                &use_request,
                &ChangeDomains,
                &"d".repeat(32),
                due,
                |_| Ok(()),
            ),
            Ok(None)
        );
        assert!(!directory.path().join("store").exists());
    }

    #[cfg(unix)]
    fn approved_owner_for_real_hook(foreign: u32) -> (FixtureRoot, PathBuf) {
        let (directory, review) = empty_owner();
        let extras = directory.path().with_extension("hook-extras");
        std::fs::create_dir(&extras).expect("separate hook fixtures");
        let checkout = extras.join("checkout");
        std::fs::create_dir(&checkout).expect("hook checkout");
        let cwd = checkout.to_str().expect("fixture cwd");
        let caller = addressed_caller_at(directory.path(), cwd);
        let mut source = permission_source();
        source["cwd"] = json!(cwd);
        source["request_digest"] = json!(super::super::request_digest("Bash", cwd, "printf one"));
        source["general_rubric_digest"] = json!(crate::rubric::GENERAL_RUBRIC_DIGEST);
        let id = request_core::request_id(b"event-one");
        let filed = Request::filed(
            id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let due = || Instant::now() + Duration::from_secs(30);
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &"d".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("real-hook source filing");
        let root = File::open(directory.path()).expect("registered descriptor");
        let current = request_core::serial::open_read_only(&root)
            .expect("checked reader")
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked source")
            .expect("source row")
            .current;
        let triage = json!({"schema":1,"items":[{"id":id,"decision":{
            "answer":{"outcome":"adjudicated-approved",
                "request_digest":source["request_digest"]},"reason":"approved"}}]});
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &BTreeMap::from([(id, current)]),
                &"e".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("real-hook approval member");
        add_foreign_history(&directory, &review, &caller, foreign);
        (directory, checkout)
    }

    #[cfg(unix)]
    fn add_foreign_history(
        directory: &FixtureRoot,
        review: &super::super::ReviewJournal,
        caller: &CallerRole,
        foreign: u32,
    ) {
        if foreign != 0 {
            let event_id = "foreign-root";
            let mut source = permission_source();
            source["event_id"] = json!(event_id);
            source["command"] = json!("printf foreign");
            source["request_digest"] = json!(super::super::request_digest(
                "Bash",
                "/workspace/project",
                "printf foreign"
            ));
            let id = request_core::request_id(event_id.as_bytes());
            let filed = Request::filed(
                id.clone(),
                "permission-case".to_owned(),
                source,
                "orchestrator".to_owned(),
                event_id.to_owned(),
                request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z")
                    .expect("source time"),
            );
            review
                .addressed_change(
                    caller,
                    &ChangeDomains,
                    AddressedChange::File(&filed),
                    &BTreeMap::new(),
                    &"a".repeat(32),
                    Instant::now() + Duration::from_secs(30),
                    |_| Ok(()),
                )
                .expect("foreign request filing");
            let root = File::open(directory.path()).expect("registered descriptor");
            let store = request_core::serial::open(&root).expect("writable fixture store");
            let registry = kinds();
            let evidence = PermissionEvidence {
                nested: &ChangeDomains,
            };
            let domains = KindSchemas::new(&registry, &evidence);
            let mut write = store
                .begin_mutation_until(
                    &domains,
                    Instant::now() + Duration::from_secs(1800),
                    Duration::from_millis(10),
                )
                .expect("foreign history mutation");
            let key = Key::new(Table::Requests, vec![Field::String(id.clone())])
                .expect("foreign current key");
            let mut current = write
                .checked_row(&key)
                .expect("foreign current")
                .expect("filed current");
            for ordinal in 1..=u64::from(foreign) {
                let prior = current.clone();
                let mut next = prior.clone();
                next["history_tip"] = json!(ordinal);
                write
                    .set_current(&id, Some(&prior), &next)
                    .expect("next foreign tip");
                let event = json!({"operation_id":"b".repeat(32),
                    "previous":ordinal - 1,"current":next,"journal":null});
                write
                    .append_history(&id, ordinal, &event)
                    .expect("next foreign event");
                current = write
                    .checked_row(&key)
                    .expect("next foreign current")
                    .expect("foreign row stays present");
            }
            stage_run_summary(&mut write, &filed, Some(&filed)).expect("foreign run charge");
            write.commit().expect("foreign events committed");
            write_foreign_legacy_evidence(directory.path(), foreign);
        }
    }

    /// ´test:unit:addressed-approval-probe-fixture´
    #[cfg(unix)]
    #[test]
    #[ignore = "manual helper startup measurement"]
    fn addressed_approval_probe_fixture() {
        let (directory, review, caller, _id) = approved_owner();
        let foreign = std::env::var("ADDRESSED_HOOK_FOREIGN_EVENTS")
            .expect("explicit fixture size")
            .parse::<u32>()
            .expect("numeric fixture size");
        add_foreign_history(&directory, &review, &caller, foreign);
        let output = std::env::var("ADDRESSED_HOOK_ROOT_OUTPUT").expect("fixture root output path");
        std::fs::write(output, directory.path().display().to_string())
            .expect("publish fixture root to measurement driver");
        std::mem::forget(directory);
    }

    #[cfg(unix)]
    fn write_foreign_legacy_evidence(root: &Path, count: u32) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join("escalations.jsonl"))
            .expect("legacy evidence fixture");
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .expect("private evidence");
        let mut writer = std::io::BufWriter::new(file);
        for index in 0..count {
            let mut event = permission_source();
            event["event_id"] = json!(format!("foreign-{index}"));
            event["command"] = json!("printf foreign");
            event["request_digest"] = json!(super::super::request_digest(
                "Bash",
                "/workspace/project",
                "printf foreign"
            ));
            event["tool_use_id"] = json!(format!("foreign-use-{index}"));
            serde_json::to_writer(&mut writer, &event).expect("foreign event bytes");
            writer.write_all(b"\n").expect("complete foreign event");
        }
        writer.flush().expect("foreign evidence flush");
    }

    /// ´test:unit:addressed-approval-probe-child´
    #[cfg(unix)]
    #[test]
    #[ignore = "manual helper startup measurement"]
    fn addressed_approval_probe_child() {
        let path = std::env::var("ADDRESSED_HOOK_PROBE_ROOT").expect("fixture root");
        let root = Path::new(&path);
        let journal =
            Journal::from_registered_root(root, Scope::Loop).expect("registered helper custody");
        let descriptor = journal.root_descriptor().expect("registered descriptor");
        let review = Journal::from_registered_descriptor_for_review(descriptor, root, Scope::Loop);
        let caller = addressed_caller(root);
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let request = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review
                .addressed_audit_approval(
                    &request,
                    &ChangeDomains,
                    Instant::now() + Duration::from_secs(60)
                )
                .expect("one indexed selection"),
            Some("event-one".to_owned())
        );
    }

    #[cfg(unix)]
    fn approval_prefix() -> KeyPrefix {
        KeyPrefix::new(
            Table::Approvals,
            vec![
                Field::String("loop".to_owned()),
                Field::String("loop-one".to_owned()),
                Field::String("orchestrator".to_owned()),
                Field::String("Bash".to_owned()),
                Field::String("/workspace/project".to_owned()),
                Field::String(super::super::request_digest(
                    "Bash",
                    "/workspace/project",
                    "printf one",
                )),
                Field::String("b".repeat(64)),
                Field::OptionalString(None),
                Field::OptionalString(None),
            ],
        )
        .expect("complete approval prefix")
    }

    /// ´test:unit:addressed-hook-escalation-files-once´
    #[cfg(unix)]
    #[test]
    fn addressed_hook_escalation_files_once() {
        let (_directory, review, caller, _id) = approved_owner();
        let record = crate::hook::addressed_escalation_fixture();
        let due = || Instant::now() + Duration::from_secs(30);
        let first = review
            .addressed_file_escalation(
                &caller,
                &ChangeDomains,
                &record,
                &"9".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("checked hook filing");
        assert_eq!(first["filed"], 1);
        let replay = review
            .addressed_file_escalation(
                &caller,
                &ChangeDomains,
                &record,
                &"9".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("same operation replays");
        assert_eq!(replay, first);
        assert!(
            review
                .addressed_file_escalation(
                    &caller,
                    &ChangeDomains,
                    &record,
                    &"a".repeat(32),
                    due(),
                    |_| Ok(()),
                )
                .is_err()
        );
    }

    /// ´test:unit:addressed-helper-document-files-once´
    #[cfg(unix)]
    #[test]
    fn addressed_helper_document_files_once() {
        let (_directory, _review, caller, _id) = approved_owner();
        let record = crate::hook::addressed_escalation_fixture();
        let source = super::super::escalation_value(&record).expect("hook-produced source");
        let document = json!({"schema":1,"command":"file","operation_id":"9".repeat(32),
            "record":source});
        let bytes = serde_json::to_vec(&document).expect("closed helper document");
        let due = || Instant::now() + Duration::from_secs(30);
        let helper = caller.entry().expect("registered helper root");
        for _ in 0..2 {
            let answer = super::super::dispatch_addressed_hook(
                helper,
                &caller,
                &ChangeDomains,
                &bytes,
                due(),
                |_| Ok(()),
            );
            assert!(matches!(
                answer,
                super::super::AddressedHookReply::Applied { .. }
            ));
        }
        let mut extra = document;
        extra["unexpected"] = json!(true);
        let extra = serde_json::to_vec(&extra).expect("extra field bytes");
        assert!(matches!(
            super::super::dispatch_addressed_hook(
                helper,
                &caller,
                &ChangeDomains,
                &extra,
                due(),
                |_| Ok(()),
            ),
            super::super::AddressedHookReply::Refused { .. }
        ));
    }

    /// ´test:unit:addressed-helper-use-replays-without-second-consumption´
    #[cfg(unix)]
    #[test]
    fn addressed_helper_use_replays_without_second_consumption() {
        let (_directory, _review, caller, _id) = approved_owner();
        let helper = caller.entry().expect("registered helper root");
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let record = super::super::escalation_value(&verdict).expect("hook verdict");
        let document = json!({"schema":1,"command":"use","operation_id":"f".repeat(32),
            "approval":crate::hook::HookWireApproval::from_request(&approval),
            "verdict":record});
        let bytes = serde_json::to_vec(&document).expect("closed use document");
        let due = || Instant::now() + Duration::from_secs(30);
        for _ in 0..2 {
            let answer = super::super::dispatch_addressed_hook(
                helper,
                &caller,
                &ChangeDomains,
                &bytes,
                due(),
                |_| Ok(()),
            );
            assert!(matches!(answer,
                super::super::AddressedHookReply::Applied { value: Value::String(ref id), .. }
                    if id == "event-one"));
        }
        let mut next = document;
        next["operation_id"] = json!("c".repeat(32));
        let answer = super::super::dispatch_addressed_hook(
            helper,
            &caller,
            &ChangeDomains,
            &serde_json::to_vec(&next).expect("second operation"),
            due(),
            |_| Ok(()),
        );
        assert!(
            matches!(
                answer,
                super::super::AddressedHookReply::Applied {
                    value: Value::Null,
                    ..
                }
            ),
            "{answer:?}"
        );
    }

    /// ´test:unit:addressed-hook-helper-child´
    #[cfg(unix)]
    #[test]
    #[ignore = "invoked only as a real helper process"]
    fn addressed_hook_helper_child() {
        let root = std::env::var("ADDRESSED_HOOK_HELPER_ROOT").expect("helper fixture root");
        let output =
            std::env::var("ADDRESSED_HOOK_HELPER_REPLY").expect("helper fixture reply path");
        let cwd = std::env::var("ADDRESSED_HOOK_HELPER_CWD")
            .unwrap_or_else(|_| "/workspace/project".to_owned());
        let caller = addressed_caller_at(Path::new(&root), &cwd);
        let mut input = Vec::new();
        std::io::stdin()
            .read_to_end(&mut input)
            .expect("helper request bytes");
        let answer = super::super::dispatch_addressed_hook(
            caller.entry().expect("helper registry entry"),
            &caller,
            &ChangeDomains,
            &input,
            Instant::now() + Duration::from_secs(30),
            |_| Ok(()),
        );
        std::fs::write(output, serde_json::to_vec(&answer).expect("closed reply"))
            .expect("publish helper reply");
    }

    #[cfg(unix)]
    fn real_helper_round(root: &Path, input: &[u8]) -> super::super::AddressedHookReply {
        let reply_path = root.join("addressed-helper-reply.json");
        let _cleanup = std::fs::remove_file(&reply_path);
        let mut child = Command::new(std::env::current_exe().expect("test helper executable"))
            .args([
                "--ignored",
                "--exact",
                "journal::owner::addressed_tests::addressed_hook_helper_child",
            ])
            .env("ADDRESSED_HOOK_HELPER_ROOT", root)
            .env(
                "ADDRESSED_HOOK_HELPER_CWD",
                std::env::var("ADDRESSED_HOOK_HELPER_CWD")
                    .unwrap_or_else(|_| "/workspace/project".to_owned()),
            )
            .env("ADDRESSED_HOOK_HELPER_REPLY", &reply_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("real helper process");
        child
            .stdin
            .take()
            .expect("helper input pipe")
            .write_all(input)
            .expect("complete helper request");
        let result = child.wait_with_output().expect("helper completion");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&std::fs::read(reply_path).expect("helper answer bytes"))
            .expect("typed helper answer")
    }

    /// ´test:unit:addressed-helper-process-checks-its-own-custody´
    #[cfg(unix)]
    #[test]
    fn addressed_helper_process_checks_its_own_custody() {
        let (directory, _review, caller, _id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let record = super::super::escalation_value(&verdict).expect("hook verdict");
        let input = serde_json::to_vec(&json!({"schema":1,"command":"use",
            "operation_id":"f".repeat(32),
            "approval":crate::hook::HookWireApproval::from_request(&approval),
            "verdict":record}))
        .expect("helper request");
        assert!(matches!(real_helper_round(directory.path(), &input),
            super::super::AddressedHookReply::Applied { value: Value::String(ref id), .. }
                if id == "event-one"));
        assert!(matches!(real_helper_round(directory.path(), &input),
            super::super::AddressedHookReply::Applied { value: Value::String(ref id), .. }
                if id == "event-one"));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))
            .expect("damage helper custody");
        let refused = real_helper_round(directory.path(), &input);
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restore private fixture custody");
        assert!(matches!(
            refused,
            super::super::AddressedHookReply::Refused { .. }
        ));
    }

    /// ´test:unit:addressed-sink-replays-an-identical-helper-answer´
    #[cfg(unix)]
    #[test]
    fn addressed_sink_replays_an_identical_helper_answer() {
        use crate::hook::EscalationSink as _;

        let (directory, _review, caller, _id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let request = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let mut sink = super::super::AddressedHookSink::new(
            super::super::RoutedJournal::from_environment(),
            |bytes: &[u8], _: Instant, _: usize| {
                serde_json::to_vec(&real_helper_round(directory.path(), bytes))
                    .map_err(|_| super::super::HookTransportError::PartialAnswer)
            },
        );
        sink.set_lock_budget(Duration::from_secs(30));
        assert_eq!(
            sink.consume_approval(&request)
                .expect("first helper answer"),
            Some("event-one".to_owned())
        );
        sink.set_lock_budget(Duration::from_secs(30));
        assert_eq!(
            sink.consume_approval(&request)
                .expect("saved helper answer"),
            Some("event-one".to_owned())
        );
    }

    /// ´test:unit:addressed-real-hook-child´
    #[cfg(unix)]
    #[test]
    #[ignore = "invoked only as a real hook process"]
    fn addressed_real_hook_child() {
        let root =
            PathBuf::from(std::env::var("ADDRESSED_HOOK_HELPER_ROOT").expect("hook fixture root"));
        let cwd = std::env::var("ADDRESSED_HOOK_HELPER_CWD").expect("hook fixture cwd");
        let tool_use_id =
            std::env::var("ADDRESSED_HOOK_TOOL_USE_ID").unwrap_or_else(|_| "use-two".to_owned());
        let input = serde_json::to_vec(&json!({
            "session_id":"main","cwd":cwd,"permission_mode":"manual",
            "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":tool_use_id,
            "tool_input":{"command":"printf one"}
        }))
        .expect("real hook request");
        let output = crate::hook_entry::execute_addressed_invocation(
            crate::hook::Mode::Enforce,
            &[std::ffi::OsString::from("hook")],
            Ok(&input),
            None,
            &Instant::now(),
            super::super::RoutedJournal::from_environment(),
            |bytes: &[u8], _: Instant, _: usize| {
                use super::super::HookTransportError as Transport;
                let scenario = std::env::var("ADDRESSED_HOOK_REPLY_MODE").unwrap_or_default();
                if scenario == "early-exit" {
                    let _exited = Command::new("/bin/false")
                        .status()
                        .map_err(|_| Transport::ExitedEarly)?;
                    return Err(Transport::ExitedEarly);
                }
                if scenario == "wrong-helper" {
                    let _other = Command::new("/bin/true")
                        .status()
                        .map_err(|_| Transport::WrongHelper)?;
                    return Err(Transport::WrongHelper);
                }
                let reply = real_helper_round(&root, bytes);
                if scenario == "no-answer" {
                    return Err(Transport::NoAnswer);
                }
                if scenario == "deadline" {
                    return Err(Transport::Deadline);
                }
                if scenario == "wrong-answer" {
                    return serde_json::to_vec(&super::super::AddressedHookReply::Applied {
                        command: "use".to_owned(),
                        operation_id: "0".repeat(32),
                        question_digest: "0".repeat(64),
                        value: json!("event-one"),
                    })
                    .map_err(|_| Transport::PartialAnswer);
                }
                let mut answer =
                    serde_json::to_vec(&reply).map_err(|_| Transport::PartialAnswer)?;
                if scenario == "half-answer" {
                    answer.truncate(answer.len() / 2);
                }
                Ok(answer)
            },
        );
        std::fs::write(
            root.join(format!("hook-answer-{tool_use_id}.json")),
            output.stdout(),
        )
        .expect("publish real hook response");
        std::fs::write(
            root.join(format!("hook-error-{tool_use_id}.txt")),
            output.stderr(),
        )
        .expect("publish hook diagnostic");
    }

    #[cfg(unix)]
    fn prepared_real_hook(foreign: u32) -> (FixtureRoot, PathBuf, PathBuf, PathBuf) {
        let (directory, checkout) = approved_owner_for_real_hook(foreign);
        let root = directory.path();
        let extras = checkout.parent().expect("hook fixture parent");
        let registry = extras.join("registry");
        std::fs::create_dir(&registry).expect("hook registry");
        std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o700))
            .expect("private registry");
        let entry = registry.join("loop-one.env");
        std::fs::write(
            &entry,
            format!(
                "LOOP_NAME=loop-one\nLOOP_SID=main\nLOOP_CWD={}\nLOOP_STATE_ROOT={}\n",
                checkout.display(),
                root.display()
            ),
        )
        .expect("registered hook identity");
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o600))
            .expect("private entry");
        let cli = extras.join("fake-cli.sh");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-cli.sh");
        std::fs::copy(source, &cli).expect("fake classifier");
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700))
            .expect("private classifier");
        (directory, checkout, registry, cli)
    }

    #[cfg(unix)]
    fn real_hook_command(
        root: &Path,
        checkout: &Path,
        registry: &Path,
        cli: &Path,
        scenario: &str,
        tool_use_id: &str,
    ) -> Command {
        let extras = checkout.parent().expect("hook fixture parent");
        let mut command = Command::new(std::env::current_exe().expect("hook test executable"));
        command
            .args([
                "--ignored",
                "--exact",
                "journal::owner::addressed_tests::addressed_real_hook_child",
            ])
            .env("ADDRESSED_HOOK_HELPER_ROOT", root)
            .env("ADDRESSED_HOOK_HELPER_CWD", checkout)
            .env("ADDRESSED_HOOK_TOOL_USE_ID", tool_use_id)
            .env("ADDRESSED_HOOK_REPLY_MODE", scenario)
            .env("PERMISSION_TRIAGE_LOOP_REGISTRY", registry)
            .env("PERMISSION_TRIAGE_STATE_ROOT", root)
            .env("PERMISSION_TRIAGE_CLI", cli)
            .env("PERMISSION_TRIAGE_FAKE_CAPTURE", extras.join("classifier"))
            .env("PERMISSION_TRIAGE_FAKE_RESPONSE", "suspicious")
            .env("PERMISSION_TRIAGE_FAKE_SCOPE", "loop")
            .env("PERMISSION_TRIAGE_MODEL_DEADLINE_MS", "2000");
        command
    }

    #[cfg(unix)]
    fn real_hook_case(scenario: &str) -> (Value, String) {
        let (directory, checkout, registry, cli) = prepared_real_hook(0);
        let root = directory.path();
        let extras = checkout.parent().expect("hook fixture parent");
        let result = real_hook_command(root, &checkout, &registry, &cli, scenario, "use-two")
            .output()
            .expect("real hook process");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let answer: Value = serde_json::from_slice(
            &std::fs::read(root.join("hook-answer-use-two.json")).expect("hook response"),
        )
        .expect("hook response JSON");
        let diagnostic =
            std::fs::read_to_string(root.join("hook-error-use-two.txt")).unwrap_or_default();
        std::fs::remove_dir_all(extras).expect("remove hook fixtures");
        (answer, diagnostic)
    }

    /// ´test:unit:addressed-real-hook-uses-approval-through-helper´
    #[cfg(unix)]
    #[test]
    fn addressed_real_hook_uses_approval_through_helper() {
        let (answer, diagnostic) = real_hook_case("");
        assert_eq!(
            answer.pointer("/hookSpecificOutput/permissionDecision"),
            Some(&json!("allow")),
            "{answer}; {diagnostic}"
        );
    }

    /// ´test:unit:addressed-real-hook-files-unapproved-escalation-through-helper´
    #[cfg(unix)]
    #[test]
    fn addressed_real_hook_files_unapproved_escalation_through_helper() {
        let (directory, checkout, registry, cli) = prepared_real_hook(0);
        let root = directory.path();
        let extras = checkout.parent().expect("hook fixture parent");
        for tool_use_id in ["use-two", "use-three"] {
            let result = real_hook_command(root, &checkout, &registry, &cli, "", tool_use_id)
                .output()
                .expect("real hook process");
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let answer: Value = serde_json::from_slice(
            &std::fs::read(root.join("hook-answer-use-three.json")).expect("hook response"),
        )
        .expect("hook JSON");
        assert_eq!(
            answer.pointer("/hookSpecificOutput/permissionDecision"),
            Some(&json!("deny")),
            "{answer}"
        );
        assert!(
            answer
                .pointer("/hookSpecificOutput/permissionDecisionReason")
                .and_then(Value::as_str)
                .is_some_and(|reason| reason.starts_with("escalation:")),
            "addressed filing completed: {answer}"
        );
        std::fs::remove_dir_all(extras).expect("remove hook fixtures");
    }

    /// ´test:unit:addressed-real-hook-refuses-uncertain-helper-answers´
    #[cfg(unix)]
    #[test]
    fn addressed_real_hook_refuses_uncertain_helper_answers() {
        for scenario in [
            "no-answer",
            "half-answer",
            "wrong-answer",
            "early-exit",
            "wrong-helper",
            "deadline",
        ] {
            let (answer, diagnostic) = real_hook_case(scenario);
            assert_eq!(
                answer.pointer("/hookSpecificOutput/permissionDecision"),
                Some(&json!("deny")),
                "{scenario}: {answer}; {diagnostic}"
            );
            let reason = answer
                .pointer("/hookSpecificOutput/permissionDecisionReason")
                .and_then(Value::as_str)
                .expect("refusal reason");
            assert!(
                reason.contains("approval may have been used"),
                "{scenario}: {reason}"
            );
            assert!(reason.contains("ask again"), "{scenario}: {reason}");
        }
    }

    /// ´test:unit:two-real-hooks-consume-only-one-approval´
    #[cfg(unix)]
    #[test]
    fn two_real_hooks_consume_only_one_approval() {
        let (directory, checkout, registry, cli) = prepared_real_hook(0);
        let root = directory.path();
        let extras = checkout.parent().expect("hook fixture parent");
        let first = real_hook_command(root, &checkout, &registry, &cli, "", "use-two")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("first hook process");
        let second = real_hook_command(root, &checkout, &registry, &cli, "", "use-three")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("competing hook process");
        let first_exit = first.wait_with_output().expect("first hook exit");
        let second_exit = second.wait_with_output().expect("second hook exit");
        assert!(
            first_exit.status.success(),
            "{}",
            String::from_utf8_lossy(&first_exit.stderr)
        );
        assert!(
            second_exit.status.success(),
            "{}",
            String::from_utf8_lossy(&second_exit.stderr)
        );
        let decisions = ["use-two", "use-three"].map(|id| {
            let bytes =
                std::fs::read(root.join(format!("hook-answer-{id}.json"))).expect("hook answer");
            let answer: Value = serde_json::from_slice(&bytes).expect("hook JSON");
            answer
                .pointer("/hookSpecificOutput/permissionDecision")
                .and_then(Value::as_str)
                .expect("hook decision")
                .to_owned()
        });
        assert_eq!(
            decisions
                .iter()
                .filter(|decision| decision.as_str() == "allow")
                .count(),
            1,
            "one approval for two hook processes: {decisions:?}"
        );
        std::fs::remove_dir_all(extras).expect("remove hook fixtures");
    }

    /// ´test:unit:uncertain-real-hook-repeat-never-credits-another-operation´
    #[cfg(unix)]
    #[test]
    fn uncertain_real_hook_repeat_never_credits_another_operation() {
        let (directory, checkout, registry, cli) = prepared_real_hook(0);
        let root = directory.path();
        let extras = checkout.parent().expect("hook fixture parent");
        for (scenario, tool_use_id, expected) in [
            ("no-answer", "use-two", "deny"),
            ("", "use-two", "deny"),
            ("", "use-three", "deny"),
        ] {
            let result = real_hook_command(root, &checkout, &registry, &cli, scenario, tool_use_id)
                .output()
                .expect("real hook process");
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let answer: Value = serde_json::from_slice(
                &std::fs::read(root.join(format!("hook-answer-{tool_use_id}.json")))
                    .expect("hook response"),
            )
            .expect("hook JSON");
            assert_eq!(
                answer.pointer("/hookSpecificOutput/permissionDecision"),
                Some(&json!(expected)),
                "{scenario}: {answer}"
            );
            if scenario.is_empty() && tool_use_id == "use-two" {
                let reason = answer.to_string();
                assert!(
                    reason.contains(
                        "approval was used by another attempt for this call: event event-one, operation "
                    ),
                    "a later hook must name the earlier consumption without granting again: {answer}"
                );
                let operation = reason
                    .split("operation ")
                    .nth(1)
                    .and_then(|tail| tail.get(..32))
                    .expect("the denial names the operation identity");
                assert!(operation.bytes().all(|byte| byte.is_ascii_hexdigit()));
            }
        }
        std::fs::remove_dir_all(extras).expect("remove hook fixtures");
    }

    /// ´test:unit:addressed-full-hook-measurement´
    #[cfg(unix)]
    #[test]
    #[ignore = "manual hook and helper latency measurement"]
    fn addressed_full_hook_measurement() {
        let foreign = std::env::var("ADDRESSED_HOOK_FOREIGN_EVENTS")
            .expect("explicit history size")
            .parse::<u32>()
            .expect("numeric history size");
        let (directory, checkout, registry, cli) = prepared_real_hook(foreign);
        let root = directory.path();
        let started = Instant::now();
        let result = real_hook_command(root, &checkout, &registry, &cli, "", "use-two")
            .output()
            .expect("whole hook round");
        let elapsed_us = started.elapsed().as_micros();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let answer: Value = serde_json::from_slice(
            &std::fs::read(root.join("hook-answer-use-two.json")).expect("hook answer"),
        )
        .expect("hook JSON");
        assert_eq!(
            answer.pointer("/hookSpecificOutput/permissionDecision"),
            Some(&json!("allow")),
            "{answer}"
        );
        let output = std::env::var("ADDRESSED_HOOK_TIME_OUTPUT").expect("timing output path");
        std::fs::write(output, elapsed_us.to_string()).expect("whole-path microseconds");
        std::fs::remove_dir_all(checkout.parent().expect("hook fixture parent"))
            .expect("remove hook fixtures");
    }

    /// ´test:unit:addressed-audit-selects-without-consuming´
    #[cfg(unix)]
    #[test]
    fn addressed_audit_selects_without_consuming() {
        let (directory, review, caller, _id) = approved_owner();
        // The later filing has the earlier event identity: selection follows
        // the approval index's original order before its event-ID tie-breaker.
        let second_id = request_core::request_id(b"event-aaa");
        let mut source = permission_source();
        source["event_id"] = json!("event-aaa");
        source["tool_use_id"] = json!("use-later");
        let second = Request::filed(
            second_id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-aaa".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let due = || Instant::now() + Duration::from_secs(30);
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&second),
                &BTreeMap::new(),
                &"7".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("second approval source");
        let root = File::open(directory.path()).expect("registered descriptor");
        let current = request_core::serial::open_read_only(&root)
            .expect("checked reader")
            .request(&second_id, &kinds(), &ChangeDomains, due())
            .expect("checked second source")
            .expect("second source row")
            .current;
        let triage = json!({"schema":1,"items":[{"id":second_id,"decision":{
            "answer":{"outcome":"adjudicated-approved",
                "request_digest":source["request_digest"]},"reason":"approved"}}]});
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &BTreeMap::from([(second_id, current)]),
                &"8".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("second approval member");
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review
                .addressed_audit_approval(&audit, &ChangeDomains, due())
                .expect("checked audit selection"),
            Some("event-one".to_owned())
        );
        let enforce = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review
                .addressed_consume_approval(
                    &enforce,
                    &ChangeDomains,
                    &"f".repeat(32),
                    due(),
                    |_| Ok(()),
                )
                .expect("audit left approval live"),
            Some("event-one".to_owned())
        );
        assert_eq!(
            review
                .addressed_audit_approval(&audit, &ChangeDomains, due())
                .expect("second approval follows consumed first"),
            Some("event-aaa".to_owned())
        );
    }

    /// ´test:unit:addressed-audit-does-not-read-foreign-history´
    #[cfg(unix)]
    #[test]
    #[cfg(debug_assertions)]
    fn addressed_audit_does_not_read_foreign_history() {
        use request_core::serial::{Access, start_test_trace, take_test_trace};

        let (_directory, review, caller, _id) = approved_owner();
        let due = || Instant::now() + Duration::from_secs(30);
        for index in 0..12_u8 {
            let event_id = format!("foreign-{index}");
            let mut source = permission_source();
            source["event_id"] = json!(event_id);
            source["command"] = json!("printf foreign");
            source["request_digest"] = json!(super::super::request_digest(
                "Bash",
                "/workspace/project",
                "printf foreign"
            ));
            let filed = Request::filed(
                request_core::request_id(event_id.as_bytes()),
                "permission-case".to_owned(),
                source,
                "orchestrator".to_owned(),
                event_id,
                request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z")
                    .expect("source time"),
            );
            review
                .addressed_change(
                    &caller,
                    &ChangeDomains,
                    AddressedChange::File(&filed),
                    &BTreeMap::new(),
                    &format!("{index:032x}"),
                    due(),
                    |_| Ok(()),
                )
                .expect("foreign source filing");
        }
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        start_test_trace();
        let selected = review
            .addressed_audit_approval(&audit, &ChangeDomains, due())
            .expect("indexed audit");
        let trace = take_test_trace();
        assert_eq!(selected.as_deref(), Some("event-one"));
        assert_eq!(
            trace
                .iter()
                .filter(|access| matches!(
                    access,
                    Access::RangeEntry {
                        table: Table::Approvals,
                        ..
                    }
                ))
                .count(),
            1,
            "one reached approval despite foreign events"
        );
        assert!(trace.iter().all(|access| !matches!(
            access,
            Access::Range {
                table: Table::History,
                ..
            } | Access::RangeEntry {
                table: Table::History,
                ..
            }
        )));
    }

    #[cfg(unix)]
    #[cfg(debug_assertions)]
    fn access_counts(
        trace: &[request_core::serial::Access],
    ) -> BTreeMap<(&'static str, &'static str), usize> {
        use request_core::serial::Access;
        let mut counts = BTreeMap::new();
        for access in trace {
            let (table, kind) = match access {
                Access::Read { table, .. } | Access::RangeEntry { table, .. } => {
                    (table.name(), "read")
                }
                Access::CacheHit { table, .. } => (table.name(), "cache"),
                Access::Write { table, .. } => (table.name(), "write"),
                Access::Range { table, .. } => (table.name(), "range"),
            };
            *counts.entry((table, kind)).or_insert(0) += 1;
        }
        counts
    }

    #[cfg(unix)]
    #[cfg(debug_assertions)]
    fn traced_hook_changes(foreign: u32) -> [BTreeMap<(&'static str, &'static str), usize>; 2] {
        use request_core::serial::{start_test_trace, take_test_trace};
        let (directory, review, caller, _id) = approved_owner();
        add_foreign_history(&directory, &review, &caller, foreign);
        let due = || Instant::now() + Duration::from_secs(30);
        let record = crate::hook::addressed_escalation_fixture();
        start_test_trace();
        review
            .addressed_file_escalation(
                &caller,
                &ChangeDomains,
                &record,
                &"9".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("traced hook filing");
        let filing = access_counts(&take_test_trace());
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let request = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        start_test_trace();
        review
            .addressed_consume_approval(
                &request,
                &ChangeDomains,
                &"f".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("traced approval use");
        let use_count = access_counts(&take_test_trace());
        [filing, use_count]
    }

    /// ´test:unit:addressed-hook-filing-and-use-ignore-foreign-events´
    #[cfg(unix)]
    #[test]
    #[cfg(debug_assertions)]
    fn addressed_hook_filing_and_use_ignore_foreign_events() {
        let short = traced_hook_changes(0);
        let long = traced_hook_changes(12);
        for (transition, short, long) in ["filing", "approval use"]
            .into_iter()
            .zip(short)
            .zip(long)
            .map(|((name, short), long)| (name, short, long))
        {
            for key in short.keys().chain(long.keys()) {
                let before = short.get(key).copied().unwrap_or(0);
                let after = long.get(key).copied().unwrap_or(0);
                assert_eq!(
                    before, after,
                    "{transition}: table={} access={} short={before} long={after}",
                    key.0, key.1
                );
            }
            assert_eq!(
                long.get(&(Table::History.name(), "range")),
                None,
                "{transition}: no history range"
            );
        }
    }

    /// ´test:unit:addressed-permission-decision-binds-the-approval-member´
    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)] // The fixture files, decides and consumes one canonical source.
    fn addressed_permission_decision_binds_the_approval_member() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let root = File::open(directory.path()).expect("registered descriptor");
        let source = permission_source();
        let id = request_core::request_id(b"event-one");
        let filed = Request::filed(
            id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        let due = || Instant::now() + Duration::from_secs(30);
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &"d".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("canonical source filing");
        let reader = request_core::serial::open_read_only(&root).expect("checked reader");
        let current = reader
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked source")
            .expect("source row")
            .current;
        let expected = BTreeMap::from([(id.clone(), current)]);
        let triage = json!({"schema":1,"items":[{"id":id,"decision":{
            "answer":{"outcome":"adjudicated-approved",
                "request_digest":source["request_digest"]},"reason":"approved"}}]});
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &expected,
                &"e".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("decision and approval member");
        let store = request_core::serial::open(&root).expect("checked store");
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &evidence);
        let mut write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("checked approval selection");
        let prefix = approval_prefix();
        let selected = write
            .select_approval(&prefix, |_| Ok(request_core::serial::ApprovalStep::Select))
            .expect("checked selection")
            .expect("approval member");
        assert_eq!(selected.source()["journal"]["event_id"], "event-one");
        assert_eq!(
            selected.disposition()["journal"]["outcome"],
            "adjudicated-approved"
        );
        assert_eq!(
            selected.current()["decision"]["answer"]["outcome"],
            "adjudicated-approved"
        );
        drop(write);
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let operation_id = "f".repeat(32);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(())
            ),
            Ok(Some("event-one".to_owned()))
        );
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(())
            ),
            Ok(Some("event-one".to_owned())),
            "a lost reply reads the saved result"
        );
        let changed_digest =
            super::super::request_digest("Bash", "/workspace/project", "printf changed");
        let changed_input = crate::hook::addressed_approval_request_with_command_fixture(
            &caller,
            &verdict,
            "printf changed",
            &changed_digest,
        );
        let stale = review
            .addressed_consume_approval(
                &changed_input,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(()),
            )
            .expect_err("the saved operation identity cannot accept a changed request");
        assert_eq!(stale.class, "request-store-conflict");
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"9".repeat(32),
                due(),
                |_| Ok(())
            ),
            Ok(None),
            "another operation cannot consume the mark twice"
        );
        let read = request_core::serial::open_read_only(&root).expect("checked reader");
        let saved = read
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked source")
            .expect("source row");
        assert_eq!(saved.current["history_tip"], 3);
        let mut write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("checked approval selection");
        assert_eq!(
            write
                .select_approval(&prefix, |_| Ok(ApprovalStep::Select))
                .expect("post-consumption lookup")
                .map(|visit| visit.key().clone()),
            None
        );
    }

    /// ´test:unit:addressed-approval-checks-digest-before-saved-replay´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_checks_digest_before_saved_replay() {
        let (_directory, review, caller, _id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let operation_id = "7".repeat(32);
        let due = || Instant::now() + Duration::from_secs(30);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(()),
            ),
            Ok(Some("event-one".to_owned()))
        );
        let wrong_digest = "0".repeat(64);
        let invalid = crate::hook::addressed_approval_request_with_command_fixture(
            &caller,
            &verdict,
            "printf other",
            &wrong_digest,
        );
        let error = review
            .addressed_consume_approval(&invalid, &ChangeDomains, &operation_id, due(), |_| Ok(()))
            .expect_err("a bad digest refuses before the saved operation is read");
        assert_eq!(error.class, "requests-permission");
    }

    /// ´test:unit:addressed-approval-retries-an-empty-selection-under-the-same-identity´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_retries_an_empty_selection_under_the_same_identity() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let operation_id = "7".repeat(32);
        let due = || Instant::now() + Duration::from_secs(30);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(()),
            ),
            Ok(None)
        );

        let source = permission_source();
        let id = request_core::request_id(b"event-one");
        let filed = Request::filed(
            id.clone(),
            "permission-case".to_owned(),
            source.clone(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &"d".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("canonical source filing");
        let root = File::open(directory.path()).expect("registered descriptor");
        let current = request_core::serial::open_read_only(&root)
            .expect("checked reader")
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked source")
            .expect("source row")
            .current;
        let triage = json!({"schema":1,"items":[{"id":id,"decision":{
            "answer":{"outcome":"adjudicated-approved",
                "request_digest":source["request_digest"]},"reason":"approved"}}]});
        review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &BTreeMap::from([(id, current)]),
                &"e".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("decision and approval member");
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &operation_id,
                due(),
                |_| Ok(()),
            ),
            Ok(Some("event-one".to_owned())),
            "the earlier empty selection did not bind the operation identity"
        );
    }

    /// ´test:unit:addressed-approval-refuses-bad-digest-and-leaves-nonmatching-source´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_bad_digest_and_leaves_nonmatching_source() {
        let (_directory, review, caller, _id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let invalid = crate::hook::addressed_approval_request_with_command_fixture(
            &caller,
            &verdict,
            "printf other",
            "41b8f04f4d70cfab1e54fc6c272b814e886ff043f1e4f877be1365c9f9ea7994",
        );
        let due = || Instant::now() + Duration::from_secs(30);
        assert_eq!(
            review
                .addressed_consume_approval(
                    &invalid,
                    &ChangeDomains,
                    &"1".repeat(32),
                    due(),
                    |_| Ok(()),
                )
                .expect_err("receiving owner checks the request digest before selection")
                .class,
            "requests-permission"
        );
        let changed_digest =
            super::super::request_digest("Bash", "/workspace/project", "printf other");
        let changed = crate::hook::addressed_approval_request_with_command_fixture(
            &caller,
            &verdict,
            "printf other",
            &changed_digest,
        );
        assert_eq!(
            review.addressed_consume_approval(
                &changed,
                &ChangeDomains,
                &"1".repeat(32),
                due(),
                |_| Ok(()),
            ),
            Ok(None),
            "a changed digest selects no member and grants no approval"
        );
        let unchanged = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review.addressed_consume_approval(
                &unchanged,
                &ChangeDomains,
                &"2".repeat(32),
                due(),
                |_| Ok(()),
            ),
            Ok(Some("event-one".to_owned())),
            "the unmatched request did not consume the approval"
        );
    }

    /// ´test:unit:addressed-approval-has-one-consumer-under-contention´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_has_one_consumer_under_contention() {
        let (_directory, review, caller, _id) = approved_owner();
        let barrier = std::sync::Barrier::new(3);
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                let verdict = crate::hook::addressed_approval_verdict_fixture();
                let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
                barrier.wait();
                review.addressed_consume_approval(
                    &approval,
                    &ChangeDomains,
                    &"3".repeat(32),
                    Instant::now() + Duration::from_secs(30),
                    |_| Ok(()),
                )
            });
            let second = scope.spawn(|| {
                let verdict = crate::hook::addressed_approval_verdict_fixture();
                let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
                barrier.wait();
                review.addressed_consume_approval(
                    &approval,
                    &ChangeDomains,
                    &"4".repeat(32),
                    Instant::now() + Duration::from_secs(30),
                    |_| Ok(()),
                )
            });
            barrier.wait();
            [
                first.join().expect("first caller"),
                second.join().expect("second caller"),
            ]
        });
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(Some(_))))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(None)))
                .count(),
            1
        );
    }

    #[cfg(unix)]
    struct RejectSelectedAnswer;

    #[cfg(unix)]
    impl NestedSchemas for RejectSelectedAnswer {
        fn kind(&self, name: &str) -> Option<bool> {
            ChangeDomains.kind(name)
        }

        fn valid(&self, domain: DomainValue<'_>, value: &Value) -> bool {
            if matches!(domain, DomainValue::DecisionAnswer { .. }) {
                false
            } else {
                ChangeDomains.valid(domain, value)
            }
        }

        fn body(&self, kind: &str, body: &Value) -> bool {
            ChangeDomains.body(kind, body)
        }

        fn answer(&self, kind: &str, body: &Value, answer: &Value) -> bool {
            ChangeDomains.answer(kind, body, answer)
        }

        fn door_class(&self, kind: &str, body: &Value) -> Option<String> {
            ChangeDomains.door_class(kind, body)
        }
    }

    /// ´test:unit:addressed-approval-refuses-a-reached-invalid-answer´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_a_reached_invalid_answer() {
        let (_directory, review, caller, _id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        let due = || Instant::now() + Duration::from_secs(30);
        let audit_error = review
            .addressed_audit_approval(&audit, &RejectSelectedAnswer, due())
            .expect_err("read-only audit refuses reached invalid answer");
        assert_eq!(audit_error.class, "request-store-integrity");
        let error = review
            .addressed_consume_approval(
                &approval,
                &RejectSelectedAnswer,
                &"5".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect_err("reached candidate answer fails owner validation");
        assert_eq!(error.class, "request-store-integrity");
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"6".repeat(32),
                due(),
                |_| Ok(()),
            ),
            Ok(Some("event-one".to_owned())),
            "a refused read has not consumed the member"
        );
    }

    /// ´test:unit:addressed-approval-refuses-decision-disposition-divergence´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_decision_disposition_divergence() {
        let (directory, review, caller, id) = approved_owner();
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let domains = KindSchemas::new(&registry, &evidence);
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let before = write
            .request(&id)
            .expect("checked row")
            .expect("current row");
        let mut changed = checked_request(&before).expect("complete request");
        changed.decision.as_mut().expect("decision").answer =
            json!({"outcome":"adjudicated-rejected"});
        stage_current_change(&mut write, Some(&before), &changed, &"7".repeat(32), None)
            .expect("later current decision");
        write.commit().expect("fixture divergence");
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let refusal = review
            .addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"8".repeat(32),
                Instant::now() + Duration::from_secs(30),
                |_| Ok(()),
            )
            .expect_err("selected disposition and current decision differ");
        assert_eq!(refusal.class, "request-store-integrity");
    }

    /// ´test:unit:addressed-approval-refuses-duplicate-disposition´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_duplicate_disposition() {
        let (directory, review, caller, id) = approved_owner();
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let domains = KindSchemas::new(&registry, &evidence);
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let before = write
            .request(&id)
            .expect("checked row")
            .expect("current row");
        let current = checked_request(&before).expect("complete request");
        let duplicate = disposition(&current, &caller).expect("disposition");
        stage_current_change(
            &mut write,
            Some(&before),
            &current,
            &"a".repeat(32),
            Some(&duplicate),
        )
        .expect("stage duplicate disposition");
        let refusal = write.commit().expect_err("one disposition per source");
        assert_eq!(refusal.class, "request-store-conflict");
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"b".repeat(32),
                Instant::now() + Duration::from_secs(30),
                |_| Ok(()),
            ),
            Ok(Some("event-one".to_owned())),
            "the refused batch left the existing approval live"
        );
    }

    /// ´test:unit:addressed-approval-refuses-wrong-request-event´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_wrong_request_event() {
        let (directory, _review) = empty_owner();
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let domains = KindSchemas::new(&registry, &evidence);
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let filed = Request::filed(
            request_core::request_id(b"another-event"),
            "permission-case".to_owned(),
            permission_source(),
            "orchestrator".to_owned(),
            "event-one".to_owned(),
            request_core::parse_utc_time("2026-09-03T00:00:00.000000000Z").expect("source time"),
        );
        stage_current_change(
            &mut write,
            None,
            &filed,
            &"c".repeat(32),
            Some(&permission_source()),
        )
        .expect("stage mismatched filing");
        let refusal = write
            .commit()
            .expect_err("event belongs to its canonical request");
        assert_eq!(refusal.class, "request-store-conflict");
        assert_eq!(store.generation(), Ok(0));
    }

    /// ´test:unit:addressed-approval-refuses-duplicate-consumption´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_refuses_duplicate_consumption() {
        let (directory, review, caller, id) = approved_owner();
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let due = || Instant::now() + Duration::from_secs(30);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"1".repeat(32),
                due(),
                |_| Ok(())
            ),
            Ok(Some("event-one".to_owned()))
        );
        let source = permission_source();
        let duplicate = approval_consumed_value(source.as_object().expect("source"), &approval)
            .expect("consumption event");
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let domains = KindSchemas::new(&registry, &evidence);
        let mut write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("fixture mutation");
        let before = write
            .request(&id)
            .expect("checked row")
            .expect("current row");
        let current = checked_request(&before).expect("complete request");
        stage_current_change(
            &mut write,
            Some(&before),
            &current,
            &"2".repeat(32),
            Some(&duplicate),
        )
        .expect("stage duplicate consumption");
        let refusal = write.commit().expect_err("one consumption per approval");
        assert_eq!(refusal.class, "request-store-conflict");
    }

    /// ´test:unit:addressed-approval-does-not-recreate-consumed-membership´
    #[cfg(unix)]
    #[test]
    fn addressed_approval_does_not_recreate_consumed_membership() {
        let (directory, review, caller, _id) = approved_owner();
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let evidence = PermissionEvidence {
            nested: &ChangeDomains,
        };
        let domains = KindSchemas::new(&registry, &evidence);
        let due = || Instant::now() + Duration::from_secs(30);
        let mut read = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("checked selection");
        let selected = read
            .select_approval(&approval_prefix(), |_| Ok(ApprovalStep::Select))
            .expect("checked approval")
            .expect("approval member");
        let key = selected.key().clone();
        let value = selected.value().clone();
        drop(read);
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        assert_eq!(
            review.addressed_consume_approval(
                &approval,
                &ChangeDomains,
                &"f".repeat(32),
                due(),
                |_| Ok(())
            ),
            Ok(Some("event-one".to_owned()))
        );
        let mut write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("fixture mutation");
        write
            .change_approval(&key, None, Some(&value))
            .expect("stage reinsert");
        let refusal = write
            .commit()
            .expect_err("consumed membership cannot be recreated");
        assert_eq!(refusal.class, "request-store-conflict");
        let mut check = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("checked lookup");
        assert!(
            check
                .select_approval(&approval_prefix(), |_| Ok(ApprovalStep::Select))
                .expect("post-refusal lookup")
                .is_none()
        );
    }

    #[cfg(unix)]
    struct ChangeDomains;

    #[cfg(unix)]
    impl NestedSchemas for ChangeDomains {
        fn kind(&self, name: &str) -> Option<bool> {
            EmptyDomains.kind(name)
        }

        fn valid(&self, domain: DomainValue<'_>, value: &Value) -> bool {
            match domain {
                DomainValue::OperationDocument {
                    command: "file" | "triage" | "review" | "adjudicate" | "consume-approval",
                } => value.is_object(),
                DomainValue::OperationResult {
                    command: "file" | "triage" | "review" | "adjudicate",
                } => value.is_object() || value.is_null(),
                DomainValue::OperationResult {
                    command: "consume-approval",
                } => value.is_string(),
                _ => EmptyDomains.valid(domain, value),
            }
        }

        fn body(&self, kind: &str, body: &Value) -> bool {
            EmptyDomains.body(kind, body)
        }

        fn answer(&self, kind: &str, body: &Value, answer: &Value) -> bool {
            EmptyDomains.answer(kind, body, answer)
        }

        fn door_class(&self, kind: &str, body: &Value) -> Option<String> {
            EmptyDomains.door_class(kind, body)
        }
    }

    /// The orchestrator of the loop that registers `root`.
    #[cfg(unix)]
    fn addressed_caller(root: &Path) -> CallerRole {
        addressed_caller_at(root, "/workspace/project")
    }

    #[cfg(unix)]
    fn addressed_caller_at(root: &Path, cwd: &str) -> CallerRole {
        let entry = format!(
            "LOOP_NAME=loop-one\nLOOP_CWD={cwd}\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
            root.display()
        );
        let entries = BTreeMap::from([("loop-one.env".to_owned(), entry.into_bytes())]);
        let registry = crate::parse_registry(b"loop-one.env\n", &entries);
        let role = crate::resolve_role(Some(&registry), 4_000_000_000, "main", cwd, None, false);
        assert!(role.is_orchestrator());
        role
    }

    /// The orchestrator of the loop that registers `root`, known by this process's token.
    #[cfg(windows)]
    fn addressed_caller(root: &Path) -> CallerRole {
        let entry = format!(
            "LOOP_NAME=loop-one\nLOOP_CWD=C:\\workspace\\project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
            root.display()
        );
        let entries = BTreeMap::from([("loop-one.env".to_owned(), entry.into_bytes())]);
        let registry = crate::parse_registry(b"loop-one.env\n", &entries);
        let role = crate::resolve_role(
            Some(&registry),
            crate::role::effective_uid().expect("own token"),
            "main",
            "C:\\workspace\\project",
            None,
            false,
        );
        assert!(role.is_orchestrator());
        role
    }

    /// ´test:unit:addressed-replay-checks-permission-scope-before-outcome´
    #[test]
    fn addressed_replay_checks_permission_scope_before_outcome() {
        let (directory, _) = empty_owner();
        let caller = addressed_caller(directory.path());
        let mut row = Request::filed(
            "a".repeat(64),
            "permission-case".to_owned(),
            json!({"loop_name":"loop-one","scope":"loop"}),
            "worker".to_owned(),
            "R".to_owned(),
            1,
        );
        assert!(checked_receiving_binding(&caller, &row).is_ok());
        row.body["scope"] = json!("estate");
        assert_eq!(
            checked_receiving_binding(&caller, &row)
                .expect_err("estate scope cannot replay under loop authority")
                .class,
            "requests-authority"
        );
        row.body["scope"] = json!("loop");
        row.body["loop_name"] = json!("another-loop");
        assert_eq!(
            checked_receiving_binding(&caller, &row)
                .expect_err("another loop cannot replay")
                .class,
            "requests-authority"
        );
    }

    /// ´test:unit:addressed-owner-current-state-and-outcome-replay´
    #[cfg(unix)]
    #[allow(clippy::too_many_lines)] // Keep the command sequence and its replay evidence together.
    #[test]
    fn addressed_owner_current_state_and_outcome_replay() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let root = File::open(directory.path()).expect("registered descriptor");
        let reader = request_core::serial::open_read_only(&root).expect("checked reader");
        let id = "a".repeat(64);
        let source = super::service::tests::waiting_door_record();
        let filed = Request::filed(
            id.clone(),
            "door-after-effect".to_owned(),
            json!({"source_id":source.id(),"record":source.value()}),
            "worker".to_owned(),
            "R".to_owned(),
            1,
        );
        let due = || Instant::now() + Duration::from_secs(30);
        let first = "1".repeat(32);
        let admission = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &first,
                due(),
                |totals| {
                    assert!(totals.requests.contains_key(&id));
                    assert!(totals.runs.contains_key("R"));
                    Err(Error::new("requests-limit", "fixture admission refusal"))
                },
            )
            .expect_err("domain admission aborts the batch");
        assert_eq!(admission.class, "requests-limit");
        assert_eq!(
            reader.request(&id, &kinds(), &ChangeDomains, due()),
            Ok(None)
        );
        assert_eq!(
            review.addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &first,
                due(),
                |_| Ok(()),
            ),
            Ok(json!({"filed":1}))
        );
        let inspection = review
            .addressed_query(
                &ChangeDomains,
                &serde_json::to_vec(&json!({"schema":1,"query":"operation","operation_id":first}))
                    .expect("operation question"),
                due(),
            )
            .expect("checked operation outcome");
        assert_eq!(inspection["outcome"]["result"], json!({"filed":1}));
        assert_eq!(inspection["outcome"]["input"]["command"], "file");
        assert_eq!(
            review.addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::File(&filed),
                &BTreeMap::new(),
                &first,
                due(),
                |_| Ok(()),
            ),
            Ok(json!({"filed":1})),
            "a lost filing reply replays its committed outcome"
        );
        let reused = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Review {
                    id: &id,
                    now_ns: 1_800_000_000_000_000_000,
                },
                &BTreeMap::new(),
                &first,
                due(),
                |_| Ok(()),
            )
            .expect_err("changed input under committed operation identity");
        assert_eq!(reused.class, "request-store-conflict");
        let saved = reader
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked filing")
            .expect("filed row");
        let expected = BTreeMap::from([(id.clone(), saved.current)]);
        let triage = json!({"schema":1,"items":[{"id":id,"mark_for_review":true}]});
        assert_eq!(
            review
                .addressed_change(
                    &caller,
                    &ChangeDomains,
                    AddressedChange::Triage(&triage),
                    &expected,
                    &"2".repeat(32),
                    due(),
                    |_| Ok(()),
                )
                .expect("mark under current preimage")["marked"],
            1
        );
        let error = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &expected,
                &"3".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect_err("stale current preimage");
        assert_eq!(error.class, "request-store-conflict");
        let marked = reader
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked marking")
            .expect("marked row");
        let expected = BTreeMap::from([(id.clone(), marked.current)]);
        let reviewed = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Review {
                    id: &id,
                    now_ns: 1_800_000_000_000_000_000,
                },
                &expected,
                &"4".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("indexed review");
        assert_eq!(reviewed["review_history"].as_array().map(Vec::len), Some(1));
        let saved = reader
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked review")
            .expect("reviewed row");
        let expected = BTreeMap::from([(id.clone(), saved.current)]);
        let reviewed_again = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Review {
                    id: &id,
                    now_ns: 1_800_000_000_000_000_010,
                },
                &expected,
                &"a".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("another indexed review");
        assert_eq!(
            reviewed_again["review_history"].as_array().map(Vec::len),
            Some(2)
        );
        let review_id = reviewed_again["review"]["review_id"]
            .as_str()
            .expect("current review identity");
        let saved = reader
            .request(&id, &kinds(), &ChangeDomains, due())
            .expect("checked later review")
            .expect("later reviewed row");
        let expected = BTreeMap::from([(id.clone(), saved.current)]);
        let adjudication = json!({"schema":1,"id":id,"review_id":review_id,
            "decision":{"answer":{"outcome":"allow"},"reason":"approved"}});
        let mut stale = adjudication.clone();
        stale["review_id"] = reviewed["review"]["review_id"].clone();
        let refusal = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Adjudicate(&stale),
                &expected,
                &"5".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect_err("stale review cannot decide");
        assert_eq!(refusal.class, "requests-review-id");
        let decided = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Adjudicate(&adjudication),
                &expected,
                &"6".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect("current adjudication");
        assert_eq!(decided["state"], "adjudicated");
        assert_eq!(decided["review_history"].as_array().map(Vec::len), Some(2));
    }

    /// ´test:unit:addressed-owner-refuses-a-late-bad-member-atomically´
    #[cfg(unix)]
    #[test]
    fn addressed_owner_refuses_a_late_bad_member_atomically() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let root = File::open(directory.path()).expect("registered descriptor");
        let due = || Instant::now() + Duration::from_secs(30);
        let ids = ["a".repeat(64), "b".repeat(64)];
        for (index, id) in ids.iter().enumerate() {
            let source = format!("R:{index}");
            let mut record = super::service::tests::waiting_door_record().value().clone();
            record["id"] = json!(source);
            let record = DoorRecord::decode(record).expect("door fixture");
            let filed = Request::filed(
                id.clone(),
                "door-after-effect".to_owned(),
                json!({"source_id":record.id(),"record":record.value()}),
                "worker".to_owned(),
                "R".to_owned(),
                1,
            );
            review
                .addressed_change(
                    &caller,
                    &ChangeDomains,
                    AddressedChange::File(&filed),
                    &BTreeMap::new(),
                    &format!("{index:032x}"),
                    due(),
                    |_| Ok(()),
                )
                .expect("filing");
        }
        let reader = request_core::serial::open_read_only(&root).expect("checked reader");
        let mut expected = BTreeMap::new();
        for id in &ids {
            let row = reader
                .request(id, &kinds(), &ChangeDomains, due())
                .expect("checked row")
                .expect("filed row");
            expected.insert(id.clone(), row.current);
        }
        let triage = json!({"schema":1,"items":[
            {"id":ids[0],"mark_for_review":true},
            {"id":ids[1],"decision":{"answer":{"outcome":"invalid"},"reason":"bad"}}
        ]});
        let failure = review
            .addressed_change(
                &caller,
                &ChangeDomains,
                AddressedChange::Triage(&triage),
                &expected,
                &"f".repeat(32),
                due(),
                |_| Ok(()),
            )
            .expect_err("bad final member refuses batch");
        assert_eq!(failure.class, "requests-answer");
        for id in &ids {
            let row = reader
                .request(id, &kinds(), &ChangeDomains, due())
                .expect("checked row")
                .expect("unchanged row");
            assert_eq!(row.current, expected[id]);
        }
        assert_eq!(
            request_core::serial::open(&root)
                .expect("checked store")
                .generation(),
            Ok(2)
        );
    }
    use std::time::Duration;

    static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

    struct FixtureRoot(PathBuf);

    impl FixtureRoot {
        /// A fresh root with mode 0700.
        #[cfg(unix)]
        fn new() -> Self {
            let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "permission-addressed-owner-{}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&path).expect("unique fixture root");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("private fixture root");
            Self(path)
        }

        /// A fresh root whose complete access rule grants this account alone.
        #[cfg(windows)]
        fn new() -> Self {
            let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
            let name = format!(
                "permission-addressed-owner-{}-{sequence}",
                std::process::id()
            );
            let base = fixture_base();
            let held = Dir::open_root(&base).expect("held fixture base");
            let owner = Principal::current().expect("own identity");
            create_dir_with(&held, name.as_ref(), &AccessPolicy::owner_only(owner))
                .expect("unique private fixture root");
            Self(base.join(name))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            let _cleanup = std::fs::remove_dir_all(&self.0);
        }
    }

    struct EmptyDomains;

    impl NestedSchemas for EmptyDomains {
        fn kind(&self, name: &str) -> Option<bool> {
            kinds()
                .iter()
                .find(|kind| kind.name == name)
                .map(|kind| kind.service)
        }

        fn valid(&self, domain: request_core::serial::DomainValue<'_>, value: &Value) -> bool {
            match domain {
                request_core::serial::DomainValue::ModeSettings => {
                    value.as_array().is_some_and(Vec::is_empty)
                }
                request_core::serial::DomainValue::Payload { .. }
                | request_core::serial::DomainValue::DecisionAnswer { .. }
                | request_core::serial::DomainValue::LearnedGroup
                | request_core::serial::DomainValue::LearnedHistory => value.is_object(),
                _ => false,
            }
        }

        fn body(&self, kind: &str, body: &Value) -> bool {
            kinds()
                .iter()
                .find(|registered| registered.name == kind)
                .is_some_and(|registered| (registered.body)(body))
        }

        fn answer(&self, kind: &str, body: &Value, answer: &Value) -> bool {
            kinds()
                .iter()
                .find(|registered| registered.name == kind)
                .is_some_and(|registered| (registered.answer)(body, answer))
        }

        fn door_class(&self, _: &str, _: &Value) -> Option<String> {
            None
        }
    }

    /// A registered root with a checked empty store.
    #[cfg(unix)]
    fn empty_owner() -> (FixtureRoot, super::super::ReviewJournal) {
        let directory = FixtureRoot::new();
        let journal = Journal::from_registered_root(directory.path(), Scope::Loop)
            .expect("registered fixture root");
        let root = journal.root_descriptor().expect("registered descriptor");
        let registry = kinds();
        let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
        let opened = request_core::serial::initialize_empty(&root, &names, &EmptyDomains)
            .expect("checked empty store");
        drop(opened);
        let review =
            Journal::from_registered_descriptor_for_review(root, directory.path(), Scope::Loop);
        (directory, review)
    }

    /// A registered root without a store, because this host declares no durability for one.
    #[cfg(windows)]
    fn empty_owner() -> (FixtureRoot, super::super::ReviewJournal) {
        let directory = FixtureRoot::new();
        let journal = Journal::from_registered_root(directory.path(), Scope::Loop)
            .expect("registered fixture root");
        (directory, super::super::ReviewJournal { journal })
    }

    fn ask(review: &super::super::ReviewJournal, query: &Value) -> Result<Value, Error> {
        review.addressed_query(
            &EmptyDomains,
            &serde_json::to_vec(&query).expect("closed question"),
            Instant::now() + Duration::from_secs(5),
        )
    }

    #[cfg(unix)]
    fn at<'a>(answer: &'a Value, path: &str) -> &'a Value {
        answer.pointer(path).expect("closed answer path")
    }

    #[cfg(unix)]
    fn populated_owner(
        extra_doors: usize,
    ) -> (FixtureRoot, super::super::ReviewJournal, Vec<String>) {
        let (directory, review) = empty_owner();
        let root = File::open(directory.path()).expect("registered fixture descriptor");
        let store = request_core::serial::open(&root).expect("checked fixture store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(120),
                Duration::from_millis(10),
            )
            .expect("fixture mutation");
        let mut ids = Vec::new();
        let mut rows = vec![
            (1, "door-after-effect", "shared-run", "", ""),
            (2, "gateway-proposal", "shared-run", "alpha", "a"),
            (3, "gateway-proposal", "zz-run", "alpha", "b"),
            (4, "gateway-proposal", "zz-run", "beta", "a"),
        ];
        rows.extend(
            (0..extra_doors).map(|offset| (offset + 5, "door-after-effect", "shared-run", "", "")),
        );
        for (number, kind, run, loop_name, gateway) in rows {
            let id = format!("{number:064x}");
            let body = if kind == "door-after-effect" {
                json!({"source_id":"door:one","record":{"id":"door:one"}})
            } else {
                json!({"schema":1,"loop_name":loop_name,"gateway_id":gateway.repeat(64),
                    "registration_digest":"a".repeat(64),"proposal":{
                        "schema":1,"lane":"worker","seq":number,"argv":["true"],
                        "reason":"fixture","queued_unix_ms":1,"timeout_seconds":1}})
            };
            let current = json!({"id":id,"kind":kind,"worker":"actor","run":run,
                "filed_ns":1,"state":"filed","waiter_gone":false,"body":"body/0",
                "decision":null,"decision_state":null,"review":null,
                "service_claim":null,"service_result":null,"history_tip":0,
                "logical_bytes":0});
            let event = json!({"operation_id":"1".repeat(32),"previous":null,
                "current":current,"journal":null});
            write.add_payload(&id, "body/0", &body).expect("body");
            write.set_current(&id, None, &current).expect("current");
            write.append_history(&id, 0, &event).expect("initial event");
            if kind == "gateway-proposal" {
                write
                    .set_gateway_member(loop_name, &gateway.repeat(64), "filed", 1, &id, true)
                    .expect("gateway membership");
            }
            write
                .set_pending(kind, "filed", 1, &id, true)
                .expect("pending");
            write.add_run_member(run, &id).expect("run membership");
            write
                .adjust_kind_count(kind, "filed", 1)
                .expect("kind count");
            ids.push(id);
        }
        write
            .set_run(
                "shared-run",
                None,
                &json!({"state":"live","custody":".launch-shared-run",
                "live":2 + extra_doors,"pending":2 + extra_doors,
                "corrections":0,"unpublished":0,"logical_bytes":0}),
            )
            .expect("shared run");
        write
            .set_run(
                "zz-run",
                None,
                &json!({"state":"live","custody":".launch-zz-run",
                "live":2,"pending":2,"corrections":0,"unpublished":0,"logical_bytes":0}),
            )
            .expect("other run");
        write
            .adjust_live_count(4 + i64::try_from(extra_doors).expect("bounded fixture count"))
            .expect("live count");
        write.commit().expect("populated fixture commit");
        (directory, review, ids)
    }

    #[cfg(unix)]
    fn selected_gateway_ids(
        root: &File,
        loop_name: &str,
        gateway: &str,
        state: &str,
    ) -> Vec<String> {
        let reader = request_core::serial::open_read_only(root).expect("checked reader");
        let prefix = KeyPrefix::new(
            Table::GatewayMembers,
            vec![
                Field::String(loop_name.to_owned()),
                Field::String(gateway.to_owned()),
                Field::String(state.to_owned()),
            ],
        )
        .expect("gateway selection");
        let page = reader
            .index_page(
                &prefix,
                None,
                &kinds(),
                &EmptyDomains,
                Instant::now() + Duration::from_secs(30),
            )
            .expect("checked gateway page");
        assert!(page.continuation.is_none());
        page.members
            .into_iter()
            .map(|member| {
                member.request.current["id"]
                    .as_str()
                    .expect("member identity")
                    .to_owned()
            })
            .collect()
    }

    /// ´test:unit:gateway-owner-membership-follows-filing-and-service-states´
    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)] // One proposal follows the owner path through each service state.
    fn gateway_owner_membership_follows_filing_and_service_states() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let gateway_a = "a".repeat(64);
        let gateway_b = "b".repeat(64);
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &gateway_a, "filed"),
            vec![ids[1].clone()]
        );
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &gateway_b, "filed"),
            vec![ids[2].clone()]
        );
        assert_eq!(
            selected_gateway_ids(&root, "beta", &gateway_a, "filed"),
            vec![ids[3].clone()]
        );

        let new_id = "f".repeat(64);
        let new = Request::filed(
            new_id.clone(),
            "gateway-proposal".to_owned(),
            json!({"schema":1,"loop_name":"alpha","gateway_id":gateway_a,
                "registration_digest":"a".repeat(64),"proposal":{
                    "schema":1,"lane":"worker","seq":5,"argv":["true"],
                    "reason":"fixture","queued_unix_ms":1,"timeout_seconds":1}}),
            "actor".to_owned(),
            "shared-run".to_owned(),
            2,
        );
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("filing mutation");
        stage_current_change(&mut write, None, &new, &"5".repeat(32), None)
            .expect("gateway filing");
        write.commit().expect("filed gateway batch");
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &gateway_a, "filed"),
            vec![ids[1].clone(), new_id]
        );

        let id = &ids[1];
        for (number, state) in ["marked", "service-pending", "completed"]
            .iter()
            .enumerate()
        {
            let mut write = store
                .begin_mutation_until(
                    &domains,
                    Instant::now() + Duration::from_secs(30),
                    Duration::from_millis(10),
                )
                .expect("state mutation");
            let prior = write
                .request(id)
                .expect("checked current")
                .expect("gateway row");
            let old_state = prior.current["state"].as_str().expect("state").to_owned();
            let mut next = checked_request(&prior).expect("domain row");
            match *state {
                "marked" => next.mark_for_review().expect("mark"),
                "service-pending" => next
                    .triage_decision(
                        request_core::Decision {
                            answer: json!({"outcome":"approve"}),
                            reason: "fixture".to_owned(),
                        },
                        &registry,
                    )
                    .expect("triage"),
                "completed" => {
                    next.claim_service("claim-one").expect("claim");
                    next.complete_service("claim-one", json!({"outcome":"completed"}))
                        .expect("complete");
                }
                _ => unreachable!("closed fixture states"),
            }
            stage_current_change(
                &mut write,
                Some(&prior),
                &next,
                &format!("{:032x}", number + 6),
                None,
            )
            .expect("gateway transition");
            write.commit().expect("transition batch");
            assert!(!selected_gateway_ids(&root, "alpha", &gateway_a, &old_state).contains(id));
            assert!(selected_gateway_ids(&root, "alpha", &gateway_a, state).contains(id));
        }

        let unchanged = &ids[3];
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("same-state mutation");
        let prior = write
            .request(unchanged)
            .expect("checked current")
            .expect("gateway row");
        let mut next = checked_request(&prior).expect("domain row");
        next.mark_waiter_gone();
        stage_current_change(&mut write, Some(&prior), &next, &"b".repeat(32), None)
            .expect("same-state transition");
        write.commit().expect("unchanged membership not rewritten");
        assert_eq!(
            selected_gateway_ids(&root, "beta", &gateway_a, "filed"),
            vec![unchanged.clone()]
        );

        let withdrawn = &ids[2];
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("withdrawal mutation");
        let prior = write
            .request(withdrawn)
            .expect("checked current")
            .expect("gateway row");
        let mut next = checked_request(&prior).expect("domain row");
        next.mark_waiter_gone();
        next.triage_decision(
            request_core::Decision {
                answer: json!({"outcome":"abandon"}),
                reason: "fixture".to_owned(),
            },
            &registry,
        )
        .expect("withdrawal decision");
        assert!(!next.claim_service("withdraw-one").expect("departed claim"));
        let result = next.service_result.as_ref().expect("nonperformance result");
        assert!(request_core::is_waiter_gone_completion(result));
        assert_eq!(
            execute_command::record::DoorReplyAssociation::from_checked_row(
                "door-before-effect",
                next.service_claim.as_deref(),
                Some(result),
                next.waiter_gone,
            ),
            Ok(execute_command::record::DoorReplyAssociation::Withdrawal),
        );
        stage_current_change(&mut write, Some(&prior), &next, &"9".repeat(32), None)
            .expect("withdrawn transition");
        write.commit().expect("withdrawn batch");
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &gateway_b, "filed"),
            Vec::<String>::new()
        );
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &gateway_b, "completed"),
            vec![withdrawn.clone()]
        );
    }

    /// ´test:unit:gateway-owner-missing-final-member-refuses-batch´
    #[cfg(unix)]
    #[test]
    fn gateway_owner_missing_final_member_refuses_batch() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = &ids[1];
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("mutation");
        let prior = write
            .request(id)
            .expect("checked current")
            .expect("gateway row");
        let mut next = checked_request(&prior).expect("domain row");
        next.mark_for_review().expect("mark");
        stage_current_change(&mut write, Some(&prior), &next, &"a".repeat(32), None)
            .expect("stage marked row and member");
        write
            .set_gateway_member("alpha", &"a".repeat(64), "marked", 1, id, false)
            .expect("remove final member");
        let error = write
            .commit()
            .expect_err("missing final member refuses batch");
        assert_eq!(error.class, "request-store-conflict");
        let after = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("read after refusal")
            .request(id)
            .expect("checked row")
            .expect("unchanged row");
        assert_eq!(after.current, prior.current);
        assert_eq!(
            selected_gateway_ids(&root, "alpha", &"a".repeat(64), "filed"),
            vec![id.clone()]
        );
    }

    /// ´test:unit:addressed-populated-owner-selects-checked-rows´
    #[cfg(unix)]
    #[test]
    fn addressed_populated_owner_selects_checked_rows() {
        let (_directory, review, ids) = populated_owner(0);
        let door = ids.first().expect("door identity");
        let gateway = ids.get(1).expect("gateway identity");
        let other_gateway = ids.get(2).expect("other gateway identity");
        let named = ask(
            &review,
            &json!({"schema":1,"query":"rows","ids":[door,other_gateway]}),
        )
        .expect("named rows");
        assert_eq!(
            at(&named, "/rows/0/record/current/kind"),
            "door-after-effect"
        );
        assert_eq!(at(&named, "/rows/1/record/body/loop_name"), "alpha");
        let run = ask(
            &review,
            &json!({"schema":1,"query":"run-rows",
            "run":"shared-run","cursor":null}),
        )
        .expect("selected run");
        assert_eq!(at(&run, "/rows").as_array().expect("rows").len(), 2);
        assert_eq!(at(&run, "/rows/0/current/id").as_str(), Some(door.as_str()));
        assert_eq!(
            at(&run, "/rows/1/current/id").as_str(),
            Some(gateway.as_str())
        );
        assert_eq!(at(&run, "/cursor"), &Value::Null);
        let pending = ask(
            &review,
            &json!({"schema":1,"query":"pending","cursor":null}),
        )
        .expect("pending members");
        assert_eq!(at(&pending, "/rows").as_array().expect("rows").len(), 4);
        let history = ask(
            &review,
            &json!({"schema":1,"query":"history",
            "id":door,"cursor":null}),
        )
        .expect("selected history");
        assert_eq!(at(&history, "/events").as_array().expect("events").len(), 1);
        assert_eq!(
            at(&history, "/events/0/current/id").as_str(),
            Some(door.as_str())
        );
    }

    /// ´test:unit:addressed-populated-run-pages-keep-their-selection´
    #[cfg(unix)]
    #[test]
    fn addressed_populated_run_pages_keep_their_selection() {
        let (_directory, review, ids) = populated_owner(256);
        let door = ids.first().expect("door identity");
        let gateway = ids.get(1).expect("gateway identity");
        let other_gateway = ids.get(2).expect("other gateway identity");
        let foreign_gateway = ids.get(3).expect("foreign gateway identity");
        let mut cursor: Option<String> = None;
        let mut selected = Vec::new();
        let mut pages = 0;
        loop {
            let page = ask(
                &review,
                &json!({"schema":1,"query":"run-rows",
                "run":"shared-run","cursor":cursor.as_deref()}),
            )
            .expect("selected page");
            let rows = at(&page, "/rows").as_array().expect("rows");
            rows.first().expect("selected page is nonempty");
            assert!(rows.len() <= 256);
            selected.extend(rows.iter().map(|row| {
                at(row, "/current/id")
                    .as_str()
                    .expect("selected id")
                    .to_owned()
            }));
            assert!(selected.len() <= 258);
            pages += 1;
            if at(&page, "/complete") == &Value::Bool(true) {
                assert_eq!(at(&page, "/cursor"), &Value::Null);
                break;
            }
            cursor = Some(
                at(&page, "/cursor")
                    .as_str()
                    .expect("exclusive last key")
                    .to_owned(),
            );
        }
        assert!(pages >= 2);
        assert_eq!(selected.len(), 258);
        let distinct: std::collections::BTreeSet<_> = selected.iter().collect();
        assert_eq!(distinct.len(), selected.len());
        assert!(selected.contains(door));
        assert!(selected.contains(gateway));
        assert!(!selected.contains(other_gateway));
        assert!(!selected.contains(foreign_gateway));
    }

    /// ´test:unit:addressed-named-writes-stage-filing-and-current-transitions´
    #[cfg(unix)]
    #[test]
    fn addressed_named_writes_stage_filing_and_current_transitions() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let new_id = "f".repeat(64);
        let new = Request::filed(
            new_id.clone(),
            "door-after-effect".to_owned(),
            json!({"source_id":"door:new","record":{"id":"door:new"}}),
            "actor".to_owned(),
            "shared-run".to_owned(),
            2,
        );
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("filing mutation");
        assert_eq!(
            stage_current_change(&mut write, None, &new, &"5".repeat(32), None),
            Ok(0)
        );
        write.commit().expect("filed batch");
        let id = ids.first().expect("selected identity");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("triage mutation");
        let filed = write.request(&new_id).expect("checked filed row");
        assert_eq!(filed.as_ref().map(|row| &row.body), Some(&new.body));
        let prior = write
            .request(id)
            .expect("checked current")
            .expect("selected row");
        let mut decided = checked_request(&prior).expect("domain row");
        decided
            .triage_decision(
                request_core::Decision {
                    answer: json!({"outcome":"allow"}),
                    reason: "owner triage".to_owned(),
                },
                &registry,
            )
            .expect("valid triage");
        assert_eq!(
            stage_current_change(&mut write, Some(&prior), &decided, &"6".repeat(32), None),
            Ok(1)
        );
        write.commit().expect("triage batch");
        let write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("decision read");
        let after = write
            .request(id)
            .expect("checked decision")
            .expect("decided row");
        assert_eq!(
            after.current.get("state"),
            Some(&Value::from("triage-decided"))
        );
        assert_eq!(after.current.get("history_tip"), Some(&Value::from(1)));
    }

    /// ´test:unit:addressed-review-binds-its-indexed-identity-in-one-batch´
    #[cfg(unix)]
    #[test]
    fn addressed_review_binds_its_indexed_identity_in_one_batch() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = ids.first().expect("door identity");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("mark mutation");
        let filed = write.request(id).expect("checked row").expect("filed row");
        let mut marked = checked_request(&filed).expect("domain row");
        marked.mark_for_review().expect("mark filed row");
        stage_current_change(&mut write, Some(&filed), &marked, &"7".repeat(32), None)
            .expect("marked transition");
        write.commit().expect("marked batch");

        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("review mutation");
        let prior = write
            .request(id)
            .expect("checked mark")
            .expect("marked row");
        let mut reviewed = checked_request(&prior).expect("domain row");
        reviewed
            .review_at_with_index(100, |candidate| {
                let key = Key::new(
                    Table::ReviewIds,
                    vec![
                        Field::String(id.clone()),
                        Field::String(candidate.to_owned()),
                    ],
                )?;
                Ok(write.checked_row(&key)?.is_some())
            })
            .expect("fresh indexed review");
        let review_id = reviewed.review.as_ref().expect("review").review_id.clone();
        stage_current_change(&mut write, Some(&prior), &reviewed, &"8".repeat(32), None)
            .expect("review transition");
        write.commit().expect("review and binding batch");

        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("adjudication mutation");
        let prior = write
            .request(id)
            .expect("checked review")
            .expect("reviewed row");
        let mut decided = checked_request(&prior).expect("domain row");
        let decision = request_core::Decision {
            answer: json!({"outcome":"refuse"}),
            reason: "owner adjudication".to_owned(),
        };
        assert_eq!(
            decided
                .adjudicate_review("stale", decision.clone(), &registry)
                .expect_err("stale review")
                .class,
            "requests-review-id"
        );
        decided
            .adjudicate_review(&review_id, decision, &registry)
            .expect("current review");
        stage_current_change(&mut write, Some(&prior), &decided, &"9".repeat(32), None)
            .expect("adjudicated transition");
        write.commit().expect("adjudication batch");
    }

    /// ´test:unit:addressed-transition-refuses-a-stale-current-preimage´
    #[cfg(unix)]
    #[test]
    fn addressed_transition_refuses_a_stale_current_preimage() {
        let (directory, _review, ids) = populated_owner(0);
        let root = File::open(directory.path()).expect("registered descriptor");
        let store = request_core::serial::open(&root).expect("checked store");
        let registry = kinds();
        let domains = KindSchemas::new(&registry, &EmptyDomains);
        let id = ids.first().expect("door identity");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("first mutation");
        let filed = write.request(id).expect("checked row").expect("filed row");
        let mut marked = checked_request(&filed).expect("domain row");
        marked.mark_for_review().expect("mark row");
        stage_current_change(&mut write, Some(&filed), &marked, &"a".repeat(32), None)
            .expect("first transition");
        write.commit().expect("first batch");
        let generation = store.generation().expect("generation");

        let mut stale = checked_request(&filed).expect("old domain row");
        stale
            .triage_decision(
                request_core::Decision {
                    answer: json!({"outcome":"allow"}),
                    reason: "stale triage".to_owned(),
                },
                &registry,
            )
            .expect("old row transition");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("second mutation");
        let error = stage_current_change(&mut write, Some(&filed), &stale, &"b".repeat(32), None)
            .expect_err("stale preimage");
        assert_eq!(error.class, "request-store-conflict");
        drop(write);
        assert_eq!(store.generation(), Ok(generation));
    }

    #[cfg(unix)]
    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(tag = "query", rename_all = "kebab-case", deny_unknown_fields)]
    enum DecodedAnswer {
        Rows {
            schema: u8,
            rows: Vec<DecodedRow>,
        },
        Pending {
            schema: u8,
            rows: Vec<Value>,
            complete: bool,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        },
        RunRows {
            schema: u8,
            rows: Vec<Value>,
            complete: bool,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        },
        History {
            schema: u8,
            id: String,
            events: Vec<Value>,
            complete: bool,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        },
    }

    #[cfg(unix)]
    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct DecodedRow {
        id: String,
        #[serde(deserialize_with = "required_nullable")]
        record: Option<Value>,
    }

    /// ´test:unit:addressed-answers-decode-as-closed-client-shapes´
    #[cfg(unix)]
    #[test]
    fn addressed_answers_decode_as_closed_client_shapes() {
        let (_directory, review) = empty_owner();
        let id = "a".repeat(64);
        let cases = [
            (
                json!({"schema":1,"query":"rows","ids":[id]}),
                DecodedAnswer::Rows {
                    schema: 1,
                    rows: vec![DecodedRow {
                        id: id.clone(),
                        record: None,
                    }],
                },
            ),
            (
                json!({"schema":1,"query":"pending","cursor":null}),
                DecodedAnswer::Pending {
                    schema: 1,
                    rows: Vec::new(),
                    complete: true,
                    cursor: None,
                },
            ),
            (
                json!({"schema":1,"query":"run-rows","run":"run","cursor":null}),
                DecodedAnswer::RunRows {
                    schema: 1,
                    rows: Vec::new(),
                    complete: true,
                    cursor: None,
                },
            ),
            (
                json!({"schema":1,"query":"history","id":id,"cursor":null}),
                DecodedAnswer::History {
                    schema: 1,
                    id,
                    events: Vec::new(),
                    complete: true,
                    cursor: None,
                },
            ),
        ];
        for (question, expected) in cases {
            let is_rows = question.get("query").and_then(Value::as_str) == Some("rows");
            let answer = ask(&review, &question).expect("checked owner answer");
            let decoded = serde_json::from_value::<DecodedAnswer>(answer.clone())
                .expect("closed client answer shape");
            assert_eq!(decoded, expected);
            let mut omitted = answer;
            if is_rows {
                let rows = omitted
                    .get_mut("rows")
                    .and_then(Value::as_array_mut)
                    .expect("rows array");
                rows.first_mut()
                    .and_then(Value::as_object_mut)
                    .expect("row object")
                    .remove("record");
            } else {
                omitted
                    .as_object_mut()
                    .expect("answer object")
                    .remove("cursor");
            }
            assert!(
                serde_json::from_value::<DecodedAnswer>(omitted).is_err(),
                "present nullable field required"
            );
        }
    }

    /// ´test:unit:addressed-continuation-is-opaque-and-bound-to-its-table´
    #[test]
    fn addressed_continuation_is_opaque_and_bound_to_its_table() {
        let key = Key::new(
            Table::History,
            vec![Field::String("a".repeat(64)), Field::Unsigned(3)],
        )
        .expect("history key");
        let token = addressed_cursor(&key).expect("continuation");
        let history = KeyPrefix::new(Table::History, vec![Field::String("a".repeat(64))])
            .expect("history selection");
        assert_eq!(
            addressed_after(Some(token.clone()), &history),
            Ok(Some(key))
        );
        let pending = KeyPrefix::new(Table::Pending, vec![]).expect("pending selection");
        assert_eq!(
            addressed_after(Some(token), &pending)
                .expect_err("other selection")
                .class,
            "requests-permission"
        );
        assert_eq!(
            addressed_after(Some("00".into()), &history)
                .expect_err("undecodable key")
                .class,
            "requests-permission"
        );
        let other_run = Key::new(
            Table::RunMembers,
            vec![Field::String("first".into()), Field::String("a".repeat(64))],
        )
        .expect("other run key");
        let selected = KeyPrefix::new(Table::RunMembers, vec![Field::String("second".into())])
            .expect("selected run");
        assert_eq!(
            addressed_after(
                Some(addressed_cursor(&other_run).expect("cursor")),
                &selected
            )
            .expect_err("other run")
            .class,
            "requests-permission"
        );
    }

    /// ´test:unit:addressed-history-absent-continuation-is-malformed´
    #[cfg(unix)]
    #[test]
    fn addressed_history_absent_continuation_is_malformed() {
        let (_directory, review) = empty_owner();
        let id = "a".repeat(64);
        let missing = Key::new(
            Table::History,
            vec![Field::String(id.clone()), Field::Unsigned(0)],
        )
        .expect("history key");
        let result = ask(
            &review,
            &json!({"schema":1,"query":"history","id":id,
                "cursor":addressed_cursor(&missing).expect("cursor")}),
        );
        assert_eq!(
            result
                .expect_err("absent event is a bad continuation")
                .class,
            "requests-permission"
        );
    }

    /// ´test:unit:addressed-empty-owner-answers-five-private-questions´
    #[cfg(unix)]
    #[test]
    fn addressed_empty_owner_answers_five_private_questions() {
        let (_directory, review) = empty_owner();
        let id = "a".repeat(64);
        assert_eq!(
            ask(&review, &json!({"schema":1,"query":"rows","ids":[id]})).expect("named absence"),
            json!({"schema":1,"query":"rows","rows":[{"id":id,"record":null}]})
        );
        assert_eq!(
            ask(
                &review,
                &json!({"schema":1,"query":"pending","cursor":null})
            )
            .expect("empty pending selection"),
            json!({"schema":1,"query":"pending","rows":[],"complete":true,"cursor":null})
        );
        assert_eq!(
            ask(
                &review,
                &json!({"schema":1,"query":"run-rows","run":"run","cursor":null})
            )
            .expect("empty filing selection"),
            json!({"schema":1,"query":"run-rows","rows":[],"complete":true,"cursor":null})
        );
        assert_eq!(
            ask(
                &review,
                &json!({"schema":1,"query":"history","id":id,"cursor":null})
            )
            .expect("empty history selection"),
            json!({"schema":1,"query":"history","id":id,"events":[],"complete":true,"cursor":null})
        );
        let operation_id = "b".repeat(32);
        assert_eq!(
            ask(
                &review,
                &json!({"schema":1,"query":"operation","operation_id":operation_id})
            )
            .expect("absent operation outcome"),
            json!({"schema":1,"query":"operation","operation_id":operation_id,"outcome":null})
        );
    }

    /// ´test:unit:addressed-unsafe-root-refuses-before-answering´
    #[cfg(unix)]
    #[test]
    fn addressed_unsafe_root_refuses_before_answering() {
        let (directory, review) = empty_owner();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o770))
            .expect("unsafe fixture root");
        let result = ask(
            &review,
            &json!({"schema":1,"query":"run-rows","run":"plausible","cursor":null}),
        )
        .expect_err("unsafe root refused");
        assert_eq!(result.class, "request-store-unavailable");
        assert_eq!(result.detail, "registered root custody");
    }

    /// ´test:unit:windows-addressed-query-refuses-an-absent-store´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_query_refuses_an_absent_store() {
        let (directory, review) = empty_owner();
        let root = request_core::Directory::open(directory.path()).expect("held root");
        assert_eq!(
            request_core::serial::initialize_empty(&root, &[], &EmptyDomains)
                .err()
                .expect("store creation refused")
                .class,
            "durability-undeclared"
        );
        let id = "a".repeat(64);
        for question in [
            json!({"schema":1,"query":"rows","ids":[id]}),
            json!({"schema":1,"query":"pending","cursor":null}),
            json!({"schema":1,"query":"run-rows","run":"run","cursor":null}),
            json!({"schema":1,"query":"history","id":id,"cursor":null}),
            json!({"schema":1,"query":"operation","operation_id":"b".repeat(32)}),
        ] {
            assert_eq!(
                ask(&review, &question).expect_err("absent store").class,
                "request-store-unavailable",
                "{question}"
            );
        }
        assert_eq!(entries(directory.path()), 0);
    }

    /// ´test:unit:windows-addressed-root-with-another-writer-refuses-before-the-store´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_root_with_another_writer_refuses_before_the_store() {
        use std::os::windows::io::AsHandle as _;
        use superloop_cli_common::platform::{
            access::{AccessEntry, Reach, Rights, grant, revoke},
            dir::Access,
            identity::Role,
        };

        let (directory, review) = empty_owner();
        let question = json!({"schema":1,"query":"run-rows","run":"plausible","cursor":null});
        let class = || ask(&review, &question).expect_err("no store answers").class;
        assert_eq!(class(), "request-store-unavailable");
        let managed = Dir::open_root_with(directory.path(), Access::Manage).expect("managed root");
        let writer = grant(
            managed.as_handle(),
            AccessEntry {
                principal: Principal::for_role("alpha", Role::Workers).expect("worker marker"),
                rights: Rights::Modify,
                reach: Reach::Object,
            },
        )
        .expect("another writer");
        assert_eq!(class(), "requests-permission");
        assert!(Journal::from_registered_root(directory.path(), Scope::Loop).is_err());
        revoke(managed.as_handle(), &writer).expect("withdrawn writer");
        assert_eq!(class(), "request-store-unavailable");
        assert!(Journal::from_registered_root(directory.path(), Scope::Loop).is_ok());
    }

    /// ´test:unit:windows-addressed-change-checks-authority-and-refuses-its-commit´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_change_checks_authority_and_refuses_its_commit() {
        let (directory, review) = empty_owner();
        let filed = filed_door();
        let class = |caller: &CallerRole| {
            review
                .addressed_change(
                    caller,
                    &EmptyDomains,
                    AddressedChange::File(&filed),
                    &BTreeMap::new(),
                    &"1".repeat(32),
                    Instant::now() + Duration::from_secs(5),
                    |_| panic!("a refused command must not reach admission"),
                )
                .expect_err("refused filing")
                .class
        };
        assert_eq!(class(&CallerRole::Unknown), "requests-permission");
        assert_eq!(entries(directory.path()), 0);
        assert_eq!(
            class(&addressed_caller(directory.path())),
            "durability-undeclared"
        );
        // The refusal precedes the lock file.
        assert_eq!(entries(directory.path()), 0);
    }

    /// ´test:unit:windows-addressed-services-refuse-before-lock-and-staging´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_services_refuse_before_lock_and_staging() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let entry = caller.entry().expect("registered loop");
        let id = "a".repeat(64);
        let preimages = BTreeMap::from([(id.clone(), json!({"id":id}))]);
        let input = serde_json::to_vec(&json!({"schema":1,"command":"gateway-withdraw",
            "operation_id":"2".repeat(32),"preimages":preimages,
            "document":{"schema":1,"id":id}}))
        .expect("closed service envelope");
        let due = Instant::now() + Duration::from_secs(5);
        let service = review.addressed_service(
            &caller,
            entry,
            &EmptyDomains,
            &input,
            &UnreachedService,
            due,
            |_| panic!("a refused command must not reach admission"),
        );
        assert_eq!(
            service.expect_err("refused service").class,
            "durability-undeclared"
        );
        assert_eq!(entries(directory.path()), 0);
        let gateway =
            review.addressed_gateway_service(&caller, entry, &EmptyDomains, &input, due, |_| {
                panic!("a refused command must not reach admission")
            });
        assert_eq!(
            gateway.expect_err("refused gateway service").class,
            "durability-undeclared"
        );
        assert_eq!(entries(directory.path()), 0);
    }

    /// ´test:unit:windows-addressed-approval-checks-digest-and-refuses-its-commit´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_approval_checks_digest_and_refuses_its_commit() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let changed = crate::hook::addressed_approval_request_with_command_fixture(
            &caller,
            &verdict,
            "printf other",
            approval.request_digest(),
        );
        let audit = crate::hook::addressed_audit_approval_request_fixture(&caller, &verdict);
        let due = || Instant::now() + Duration::from_secs(5);
        let consume = |request: &crate::hook::ApprovalRequest<'_>| {
            review.addressed_consume_approval(
                request,
                &EmptyDomains,
                &"1".repeat(32),
                due(),
                |_| panic!("a refused command must not reach admission"),
            )
        };
        assert_eq!(
            consume(&changed).expect_err("changed command").class,
            "requests-permission"
        );
        // An absent store holds no approval, so neither question grants one.
        assert_eq!(consume(&approval), Ok(None));
        assert_eq!(
            review.addressed_audit_approval(&audit, &EmptyDomains, due()),
            Ok(None)
        );
        assert_eq!(entries(directory.path()), 0);

        let held = Dir::open_root(directory.path()).expect("held root");
        let owner = Principal::current().expect("own identity");
        create_dir_with(&held, "store".as_ref(), &AccessPolicy::owner_only(owner))
            .expect("store directory without content");
        assert_eq!(
            consume(&approval).expect_err("refused consumption").class,
            "durability-undeclared"
        );
        assert_eq!(
            review
                .addressed_audit_approval(&audit, &EmptyDomains, due())
                .expect_err("damaged store")
                .class,
            "request-store-unavailable"
        );
        // The refusal precedes the lock file.
        assert_eq!(entries(directory.path()), 1);
    }

    /// ´test:unit:windows-addressed-helper-refuses-filing-and-grants-nothing´
    #[cfg(windows)]
    #[test]
    fn windows_addressed_helper_refuses_filing_and_grants_nothing() {
        use super::super::AddressedHookReply as Reply;

        let (directory, _review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let answer = |document: &Value| {
            super::super::dispatch_addressed_hook(
                caller.entry().expect("registered loop"),
                &caller,
                &EmptyDomains,
                &serde_json::to_vec(document).expect("closed helper document"),
                Instant::now() + Duration::from_secs(5),
                |_| panic!("a refused command must not reach admission"),
            )
        };
        let source = super::super::escalation_value(&crate::hook::addressed_escalation_fixture())
            .expect("hook-produced source");
        let filed = answer(
            &json!({"schema":1,"command":"file","operation_id":"9".repeat(32),
            "record":source}),
        );
        assert!(
            matches!(&filed, Reply::Refused { kind, .. } if kind == "durability-undeclared"),
            "{filed:?}"
        );
        let verdict = crate::hook::addressed_approval_verdict_fixture();
        let approval = crate::hook::addressed_approval_request_fixture(&caller, &verdict);
        let record = super::super::escalation_value(&verdict).expect("hook verdict");
        let used = answer(
            &json!({"schema":1,"command":"use","operation_id":"f".repeat(32),
            "approval":crate::hook::HookWireApproval::from_request(&approval),
            "verdict":record}),
        );
        assert!(
            matches!(
                &used,
                Reply::Applied {
                    value: Value::Null,
                    ..
                }
            ),
            "{used:?}"
        );
        assert_eq!(entries(directory.path()), 0);
    }

    /// ´test:unit:windows-owner-transaction-previews-and-refuses-its-commit´
    #[cfg(windows)]
    #[test]
    fn windows_owner_transaction_previews_and_refuses_its_commit() {
        let (directory, review) = empty_owner();
        let caller = addressed_caller(directory.path());
        let envelope = |row: &Request| {
            serde_json::to_vec(&json!({"schema":1,
                "scope":{"kinds":[row.kind],"operations":["file"]},
                "preimages":[{"id":row.id,"token":null}],"records":[row],
                "document":null,"id":null,"pending":false,"now_ns":1,"publication":null}))
            .expect("scoped envelope")
        };
        // This envelope files gateway proposals only; doors have their own filing.
        assert_eq!(
            review
                .owner_scoped_preview(&caller, "file", &envelope(&filed_door()))
                .expect_err("door in a gateway filing")
                .detail,
            "gateway filing envelope fields"
        );
        let filed = Request::filed(
            "b".repeat(64),
            "gateway-proposal".to_owned(),
            json!({"schema":1,"loop_name":"loop-one","gateway_id":"c".repeat(64),
                "registration_digest":"d".repeat(64),"proposal":{
                    "schema":1,"lane":"lane","seq":1,"argv":["true"],
                    "reason":"fixture","queued_unix_ms":1,"timeout_seconds":60}}),
            "lane".to_owned(),
            "1".to_owned(),
            1_000_000,
        );
        let input = envelope(&filed);
        let preview = review
            .owner_scoped_preview(&caller, "file", &input)
            .expect("filing preview");
        assert_eq!(preview["rows"][0]["id"], json!(filed.id));
        assert_eq!(
            review
                .journal
                .owner_scoped_transaction(&caller, "file", &input, true)
                .expect_err("undeclared durability")
                .class,
            "durability-undeclared"
        );
        // The refusal precedes both lock files.
        assert_eq!(entries(directory.path()), 0);
        let bulk = serde_json::to_vec(&json!({"schema":1,
            "scope":{"kinds":["door-before-effect","door-after-effect"],
                "operations":["rewrite-door"]},
            "preimages":[],"records":[],"document":null,"id":null,"pending":false,
            "now_ns":1,"publication":[]}))
        .expect("bulk envelope");
        assert_eq!(
            review
                .journal
                .owner_bulk_transaction(&caller, "rewrite-door", &bulk, true)
                .expect_err("undeclared durability")
                .class,
            "durability-undeclared"
        );
        assert_eq!(entries(directory.path()), 0);
    }

    #[cfg(windows)]
    fn filed_door() -> Request {
        Request::filed(
            "a".repeat(64),
            "door-after-effect".to_owned(),
            json!({"source_id":"R:1","record":{"id":"R:1"}}),
            "worker".to_owned(),
            "R".to_owned(),
            1,
        )
    }

    #[cfg(windows)]
    fn entries(directory: &Path) -> usize {
        std::fs::read_dir(directory).expect("fixture root").count()
    }

    /// ´test:unit:addressed-custody-refuses-a-foreign-effective-identity´
    #[cfg(unix)]
    #[test]
    #[ignore = "requires podman unshare mapped UIDs 41001 and 41002 with dac_override"]
    fn addressed_custody_refuses_a_foreign_effective_identity() {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        use nix::unistd::{Uid, chown};
        use std::os::fd::AsRawFd;
        use std::process::Command;

        assert!(Uid::effective().is_root(), "mapped root required");
        let root = FixtureRoot::new();
        chown(root.path(), Some(Uid::from_raw(41001)), None).expect("fixture owner");
        let binary = std::fs::File::open(std::env::current_exe().expect("test binary"))
            .expect("opened test binary");
        fcntl(&binary, FcntlArg::F_SETFD(FdFlag::empty())).expect("inherit test binary descriptor");
        for (uid, expected) in [(41001, "accepted"), (41002, "refused")] {
            let output = Command::new("/usr/bin/setpriv")
                .args([
                    format!("--reuid={uid}"),
                    format!("--regid={uid}"),
                    "--clear-groups".into(),
                    "--inh-caps=-all,+dac_override".into(),
                    "--ambient-caps=-all,+dac_override".into(),
                ])
                .arg(format!("/proc/self/fd/{}", binary.as_raw_fd()))
                .args([
                    "--ignored",
                    "--exact",
                    "journal::owner::addressed_tests::addressed_custody_child",
                    "--nocapture",
                ])
                .env_clear()
                .env("PERMISSION_ADDRESSED_ROOT", root.path())
                .env("PERMISSION_ADDRESSED_EXPECTED", expected)
                .output()
                .expect("fixture child");
            assert!(
                output.status.success(),
                "{uid}: stdout: {} stderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// ´test:unit:addressed-custody-child´
    #[cfg(unix)]
    #[test]
    #[ignore = "invoked only by the mapped-identity custody fixture"]
    fn addressed_custody_child() {
        let root = PathBuf::from(std::env::var("PERMISSION_ADDRESSED_ROOT").expect("fixture root"));
        let expected = std::env::var("PERMISSION_ADDRESSED_EXPECTED").expect("fixture verdict");
        let directory = std::fs::File::open(&root).expect("inherited custody descriptor");
        if expected == "accepted" {
            let registry = kinds();
            let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
            let opened = request_core::serial::initialize_empty(&directory, &names, &EmptyDomains)
                .expect("checked empty store");
            drop(opened);
        }
        let review = Journal::from_registered_descriptor_for_review(directory, &root, Scope::Loop);
        let question = json!({"schema":1,"query":"run-rows","run":"plausible","cursor":null});
        let result = ask(&review, &question);
        if expected == "accepted" {
            assert_eq!(
                result.expect("custody owner admitted").get("rows"),
                Some(&json!([]))
            );
        } else {
            let refusal = result.expect_err("foreign owner refused");
            assert_eq!(refusal.class, "requests-permission");
            assert_eq!(refusal.detail, "request root owner differs");
        }
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    /// ´test:unit:owner-preimage-token-binds-complete-validated-row´
    #[test]
    fn owner_preimage_token_binds_complete_validated_row() {
        let row = Request::filed(
            "a".repeat(64),
            "door-before-effect".to_owned(),
            json!({"source_id":"run:a","record":{"fraction":0.125,"id":"run:a"}}),
            "worker".to_owned(),
            "run".to_owned(),
            0,
        );
        Collection {
            schema: 1,
            revision: 0,
            requests: vec![row.clone()],
        }
        .validate(&kinds())
        .expect("validated example");
        let declared = serde_json::to_vec(&row).expect("declared bytes");
        let canonical = serde_json::to_vec(&serde_json::to_value(&row).expect("value"))
            .expect("canonical bytes");
        assert_ne!(declared, canonical, "fixture distinguishes field order");
        assert_eq!(canonical.len(), 365);
        assert_eq!(
            row_token(&row).expect("token"),
            "32a4b84f83f04e436d0b1ae0b739ce391bc435c85a4410936cf4a1cc01682299"
        );
    }

    /// ´test:unit:bulk-selection-refuses-a-removed-selected-row´
    #[test]
    fn bulk_selection_refuses_a_removed_selected_row() {
        let saved = Collection {
            schema: 1,
            revision: 1,
            requests: Vec::new(),
        };
        let selected = vec![NamedPreimage {
            id: "a".repeat(64),
            token: Some("b".repeat(64)),
        }];
        let error = check_bulk_membership(&saved, &selected).expect_err("removed member");
        assert_eq!(error.class, "requests-conflict");
        assert_eq!(error.detail, "bulk door membership changed");
    }

    /// ´test:unit:bulk-size-refuses-answer-and-replacement-before-publication´
    #[test]
    fn bulk_size_refuses_answer_and_replacement_before_publication() {
        let answer = json!({"schema":1,"selection":[]});
        let next = Collection {
            schema: 1,
            revision: 1,
            requests: Vec::new(),
        };
        let answer_bytes = serde_json::to_vec(&answer).expect("answer bytes").len() as u64;
        let retained = b"{\"schema\":\"permission-case\",\"event_id\":\"retained\"}\n";
        let published = publication_bytes(retained, &next, &next, &CallerRole::Unknown)
            .expect("publication with retained permission");
        let snapshot_only = publication_bytes(&[], &next, &next, &CallerRole::Unknown)
            .expect("snapshot without retained permission");
        let replacement_bytes = published.len() as u64;
        assert!(replacement_bytes > snapshot_only.len() as u64);
        assert_eq!(
            check_bulk_size_with_caps(&answer, &published, 0, answer_bytes - 1, replacement_bytes)
                .expect_err("answer cap")
                .class,
            "requests-bulk-size"
        );
        assert_eq!(
            check_bulk_size_with_caps(
                &answer,
                &published,
                0,
                answer_bytes,
                snapshot_only.len() as u64,
            )
            .expect_err("replacement cap")
            .class,
            "requests-bulk-size"
        );
        check_bulk_size_with_caps(&answer, &published, 0, answer_bytes, replacement_bytes)
            .expect("at both bounds");
    }
}
