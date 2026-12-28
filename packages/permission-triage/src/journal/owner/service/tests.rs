#![allow(clippy::indexing_slicing)] // Fixture JSON has fixed fields and missing fields should fail visibly.

use super::*;
use request_core::State;
#[cfg(unix)]
use request_core::serial::{DomainValue, KindSchemas, NestedSchemas};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
struct FixtureRoot(PathBuf);

#[cfg(unix)]
impl FixtureRoot {
    fn new() -> Self {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "permission-gateway-stage-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("unique fixture root");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("private fixture root");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
struct FixtureDomains;

#[cfg(unix)]
impl NestedSchemas for FixtureDomains {
    fn kind(&self, name: &str) -> Option<bool> {
        kinds()
            .iter()
            .find(|kind| kind.name == name)
            .map(|kind| kind.service)
    }

    fn valid(&self, domain: DomainValue<'_>, value: &Value) -> bool {
        match domain {
            DomainValue::ModeSettings => {
                value.as_array().is_some_and(|settings| settings.len() <= 1)
            }
            DomainValue::ModeSetting
            | DomainValue::OperationDocument {
                command:
                    "file" | "claim" | "effect" | "withdraw" | "reply" | "triage" | "review"
                    | "adjudicate",
            }
            | DomainValue::OperationResult {
                command:
                    "file" | "claim" | "effect" | "withdraw" | "reply" | "triage" | "review"
                    | "adjudicate",
            }
            | DomainValue::Payload { .. }
            | DomainValue::DecisionAnswer { .. }
            | DomainValue::LearnedGroup
            | DomainValue::LearnedHistory => value.is_object(),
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

#[cfg(unix)]
fn staged_fixture() -> (FixtureRoot, File, String) {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("fixture mutation");
    let id = "a".repeat(64);
    let body = json!({"schema":1,"loop_name":"alpha","gateway_id":"b".repeat(64),
        "registration_digest":"c".repeat(64),"proposal":{
            "schema":1,"lane":"worker","seq":1,"argv":["true"],
            "reason":"fixture","queued_unix_ms":1,"timeout_seconds":1}});
    let current = json!({"id":id,"kind":"gateway-proposal","worker":"actor","run":"run",
        "filed_ns":1,"state":"service-pending","waiter_gone":false,"body":"body/0",
        "decision":{"answer":{"outcome":"approve"},"reason":"fixture"},
        "decision_state":"triage-decided","review":null,"service_claim":null,
        "service_result":null,"history_tip":0,"logical_bytes":0});
    let event = json!({"operation_id":"1".repeat(32),"previous":null,
        "current":current,"journal":null});
    write.add_payload(&id, "body/0", &body).expect("body");
    write.set_current(&id, None, &current).expect("current");
    write.append_history(&id, 0, &event).expect("initial event");
    write
        .set_gateway_member("alpha", &"b".repeat(64), "service-pending", 1, &id, true)
        .expect("gateway membership");
    write
        .set_pending("gateway-proposal", "service-pending", 1, &id, true)
        .expect("pending membership");
    write.add_run_member("run", &id).expect("run membership");
    write
        .adjust_kind_count("gateway-proposal", "service-pending", 1)
        .expect("kind count");
    write
        .set_run(
            "run",
            None,
            &json!({"state":"live","custody":".launch-run",
            "live":1,"pending":1,"corrections":0,"unpublished":0,"logical_bytes":0}),
        )
        .expect("run summary");
    write.adjust_live_count(1).expect("live count");
    write.commit().expect("fixture commit");
    drop(store);
    (directory, root, id)
}

fn pending() -> Request {
    let mut record = Request::filed(
        "a".repeat(64),
        "gateway-proposal".to_owned(),
        json!({"schema":1}),
        "worker".to_owned(),
        "run".to_owned(),
        1,
    );
    record.state = State::ServicePending;
    record
}

#[cfg(unix)]
pub fn waiting_door_record() -> execute_command::door_record::DoorRecord {
    use execute_command::{door_record::ModeSetting, policy::DoorMode};
    let first = ModeSetting::first(DoorMode::Audit, DoorMode::Audit, "owner", "fixture", "1")
        .expect("mode setting");
    let mut value = json!({
        "schema":6,"id":"R:1a","loop":"alpha","run":"R",
        "worker_uid":3000,"class":"git","shape_key":"git:upload",
        "operation":"git-upload","mirror_ref":"refs/heads/lane/alpha",
        "mode":"audit","floor":"audit","class_setting":first.value(),
        "loop_setting":first.value(),"would_do":{"decision":"allow","reason":"fixture"},
        "effect":{"state":"pending","reason":null,"exit_status":null,"ref_check":null,
            "stdin_bytes":0,"bound":16_777_216,"output_bytes":0,"stdout_bytes":0,
            "stderr_bytes":0,"queue_wall_seconds":null,"mediation_wall_seconds":0.0,
            "compute_wall_seconds":0.0,"ending":execute_command::door_record::unobserved_ending()},
        "state":"waiting","mark_reason":null,"review":null,"label":null,"filed_at":"1",
        "would_do_source":"fast-lane","decision_tier":"fast-lane"
    });
    for key in [
        "matched_rule",
        "agent_verdict",
        "agent_scope",
        "agent_reason",
        "agent_model",
        "agent_configured_model",
        "agent_wall_ms",
        "agent_status",
        "rubric_digest",
        "agent_observations",
    ] {
        value[key] = Value::Null;
    }
    execute_command::door_record::DoorRecord::decode(value).expect("door record")
}

/// ´test:unit:door-owner-entry-cost-stays-in-its-scope´
#[cfg(unix)]
#[test]
#[cfg(debug_assertions)]
fn door_owner_entry_cost_stays_in_its_scope() {
    const REVIEW_HISTORY_EXTRA: usize = 10;
    let short = addressed_door_cost_case(20);
    let long = addressed_door_cost_case(80);
    assert_eq!(
        short.keys().collect::<Vec<_>>(),
        long.keys().collect::<Vec<_>>()
    );
    for (transition, short_counts) in &short {
        let long_counts = long.get(transition).expect("matching transition");
        for key in short_counts.keys().chain(long_counts.keys()) {
            let before = short_counts.get(key).copied().unwrap_or_default();
            let after = long_counts.get(key).copied().unwrap_or_default();
            let own_review_history = key == &("read".to_owned(), "history".to_owned())
                && matches!(*transition, "review" | "adjudication");
            assert_eq!(
                before.rows + usize::from(own_review_history) * REVIEW_HISTORY_EXTRA,
                after.rows,
                "{transition}: {} {} rows short={} long={}",
                key.0,
                key.1,
                before.rows,
                after.rows
            );
            assert!(
                own_review_history
                    || after.bytes <= before.bytes + 32 && before.bytes <= after.bytes + 32,
                "{transition}: {} {} bytes short={} long={} (bound 32)",
                key.0,
                key.1,
                before.bytes,
                after.bytes
            );
        }
        for (kind, table) in short_counts.keys() {
            assert!(
                kind != "range-call",
                "{transition}: {table} range entries short={} long={} (allowed 0)",
                short_counts
                    .get(&("range".to_owned(), table.clone()))
                    .map_or(0, |v| v.rows),
                long_counts
                    .get(&("range".to_owned(), table.clone()))
                    .map_or(0, |v| v.rows)
            );
            assert!(
                kind != "foreign-key",
                "{transition}: {table} foreign keys short={} long={} (allowed 0)",
                short_counts
                    .get(&(kind.clone(), table.clone()))
                    .map_or(0, |v| v.rows),
                long_counts
                    .get(&(kind.clone(), table.clone()))
                    .map_or(0, |v| v.rows)
            );
        }
    }
}

/// ´test:unit:addressed-door-entry-admission-and-replay´
#[cfg(unix)]
#[test]
#[cfg(debug_assertions)]
fn addressed_door_entry_admission_and_replay() {
    drop(addressed_door_cost_case(20));
}

#[cfg(unix)]
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AccessTotal {
    rows: usize,
    bytes: usize,
}

#[cfg(unix)]
#[cfg(debug_assertions)]
type AccessCounts = std::collections::BTreeMap<(String, String), AccessTotal>;

#[cfg(unix)]
#[cfg(debug_assertions)]
#[allow(clippy::too_many_lines)] // Check each addressed table against its own key fields.
fn door_accesses(
    into: &mut std::collections::BTreeMap<&'static str, AccessCounts>,
    name: &'static str,
    request_id: &str,
    operation_id: &str,
) {
    use request_core::serial::{Access, Field, Key, KeyPrefix, Table, take_test_trace};
    let mut counts = AccessCounts::new();
    let own_request = Key::new(Table::Requests, vec![Field::String(request_id.to_owned())])
        .expect("own request key")
        .encode();
    let own_operation = Key::new(
        Table::Operations,
        vec![Field::String(operation_id.to_owned())],
    )
    .expect("own operation key")
    .encode();
    let own_shape_member = Key::new(
        Table::ShapeMembers,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
            Field::String(request_id.to_owned()),
        ],
    )
    .expect("own shape member key")
    .encode();
    let evidence_keys: Vec<_> = ["allow", "refuse"]
        .iter()
        .map(|treatment| {
            Key::new(
                Table::LearnedEvidence,
                vec![
                    Field::String("git".to_owned()),
                    Field::String("git-upload".to_owned()),
                    Field::String("git:upload".to_owned()),
                    Field::String((*treatment).to_owned()),
                    Field::String(request_id.to_owned()),
                ],
            )
            .expect("own evidence key")
            .encode()
        })
        .collect();
    let own_history = KeyPrefix::new(Table::History, vec![Field::String(request_id.to_owned())])
        .expect("own history prefix")
        .bounds();
    let own_payloads = KeyPrefix::new(Table::Payloads, vec![Field::String(request_id.to_owned())])
        .expect("own payload prefix")
        .bounds();
    for access in take_test_trace() {
        let (kind, table, key, bytes) = match access {
            Access::CacheHit { table, key } => ("cache-hit", table, key, 0),
            Access::Read { table, key, bytes } => ("read", table, key, bytes),
            Access::Write { table, key, bytes } => ("write", table, key, bytes),
            Access::Range {
                table,
                lower,
                upper,
            } => {
                assert!(
                    lower < upper,
                    "{name}: {} invalid range bounds",
                    table.name()
                );
                ("range-call", table, lower, 0)
            }
            Access::RangeEntry { table, key, bytes } => ("range", table, key, bytes),
        };
        let own = match table {
            Table::History => Some(&own_history),
            Table::Payloads => Some(&own_payloads),
            _ => None,
        };
        let mut foreign = own.is_some_and(|(lower, upper)| key < *lower || key >= *upper);
        let expected = match table {
            Table::Requests => Some(key == own_request),
            Table::Operations => Some(key == own_operation),
            Table::ShapeMembers => Some(key == own_shape_member),
            Table::LearnedEvidence => Some(evidence_keys.contains(&key)),
            _ => None,
        };
        foreign |= expected.is_some_and(|own| !own);
        if kind != "range-call" {
            let decoded = Key::decode(table, &key).expect("traced key is checked");
            let fields = decoded.fields();
            let string_at = |index| match fields.get(index) {
                Some(Field::String(value)) => Some(value.as_str()),
                _ => None,
            };
            foreign |= match table {
                Table::Pending => string_at(3) != Some(request_id),
                Table::RunMembers => string_at(0) != Some("R") || string_at(1) != Some(request_id),
                Table::ReviewIds | Table::Unresolved => string_at(0) != Some(request_id),
                Table::Shapes => {
                    fields
                        != [
                            Field::String("git".to_owned()),
                            Field::String("git-upload".to_owned()),
                            Field::String("git:upload".to_owned()),
                        ]
                }
                Table::Runs => string_at(0) != Some("R"),
                Table::Policy => match string_at(0) {
                    Some("mode") => string_at(1) != Some("class") || string_at(2) != Some("git"),
                    Some("class") => string_at(1) != Some("git"),
                    Some("counts") => !matches!(
                        string_at(1),
                        Some("door-before-effect" | "door-after-effect")
                    ),
                    Some("learned" | "capacity") => false,
                    _ => true,
                },
                Table::Requests
                | Table::History
                | Table::Payloads
                | Table::Operations
                | Table::ShapeMembers
                | Table::LearnedEvidence
                | Table::Metadata => false,
                Table::IdentityAliases | Table::GatewayMembers | Table::Approvals => true,
            };
        }
        if foreign {
            counts
                .entry(("foreign-key".to_owned(), table.name().to_owned()))
                .or_default()
                .rows += 1;
        }
        let total = counts
            .entry((kind.to_owned(), table.name().to_owned()))
            .or_default();
        total.rows += 1;
        total.bytes += bytes;
    }
    into.insert(name, counts);
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)] // Reuse the routed entry sequence for both history sizes.
#[cfg(debug_assertions)]
fn addressed_door_cost_case(
    extra: usize,
) -> std::collections::BTreeMap<&'static str, AccessCounts> {
    let mut accesses = std::collections::BTreeMap::new();
    let directory = FixtureRoot::new();
    let journal = Journal::from_registered_root(directory.path(), Scope::Loop)
        .expect("registered fixture root");
    let root = journal.root_descriptor().expect("registered descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let review =
        Journal::from_registered_descriptor_for_review(root, directory.path(), Scope::Loop);
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let entry = format!(
        "LOOP_NAME=alpha\nLOOP_CWD=/workspace/project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
        directory.path().display()
    );
    let entries = std::collections::BTreeMap::from([("alpha.env".to_owned(), entry.into_bytes())]);
    let role_registry = crate::parse_registry(b"alpha.env\n", &entries);
    let caller = crate::role::resolve_role(
        Some(&role_registry),
        0,
        "main",
        "/workspace/project",
        None,
        false,
    );
    let loop_entry = caller.entry().expect("registered caller");
    if extra > 0 {
        for index in 1..=extra {
            let mut value = waiting_door_record().value().clone();
            value["id"] = json!(format!("R:{index:x}f"));
            let record = execute_command::door_record::DoorRecord::decode(value)
                .expect("unrelated door record");
            let request = Request::filed(
                format!("{index:064x}"),
                "door-before-effect".to_owned(),
                json!({"source_id":record.id(),"record":record.value()}),
                "worker".to_owned(),
                "R".to_owned(),
                index as u64,
            );
            review
                .addressed_change(
                    &caller,
                    &FixtureDomains,
                    AddressedChange::File(&request),
                    &std::collections::BTreeMap::new(),
                    &format!("{:032x}", 1000 + index),
                    Instant::now() + Duration::from_secs(30),
                    |_| Ok(()),
                )
                .expect("related filing through owner entry");
            if index % 2 == 0 {
                let due = || Instant::now() + Duration::from_secs(30);
                let current = || {
                    let write = store
                        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
                        .expect("related preimage mutation");
                    write
                        .request(&request.id)
                        .expect("related checked row")
                        .expect("related request")
                        .current
                };
                let decision = json!({"schema":1,"items":[{"id":request.id,"decision":{
                    "answer":{"outcome":"allow"},"reason":"related"}}]});
                review
                    .addressed_change(
                        &caller,
                        &FixtureDomains,
                        AddressedChange::Triage(&decision),
                        &std::collections::BTreeMap::from([(request.id.clone(), current())]),
                        &format!("{:032x}", 2000 + index * 10),
                        due(),
                        |_| Ok(()),
                    )
                    .expect("related decision through owner entry");
                let mut effect = record.value()["effect"].clone();
                effect["state"] = json!("completed");
                effect["ref_check"] = json!("not-applicable");
                for (offset, command, document) in [
                    (
                        1,
                        "claim",
                        json!({"schema":1,"id":request.id,"claim":"executor"}),
                    ),
                    (
                        2,
                        "effect",
                        json!({"schema":1,"id":request.id,"claim":"executor","result":effect}),
                    ),
                    (
                        3,
                        "reply",
                        json!({"schema":1,"id":request.id,"final_write":"failed"}),
                    ),
                ] {
                    let envelope = json!({"schema":1,"command":command,
                        "operation_id":format!("{:032x}", 2000 + index * 10 + offset),
                        "preimages":{request.id.clone():current()},"document":document});
                    review
                        .addressed_door_service(
                            &caller,
                            loop_entry,
                            &FixtureDomains,
                            &serde_json::to_vec(&envelope).expect("related envelope"),
                            due(),
                            |_| Ok(()),
                        )
                        .expect("related command through owner entry");
                }
            }
        }
    }
    let completed_id = format!("{extra:064x}");
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("related witness mutation");
    let completed = write
        .request(&completed_id)
        .expect("related checked row")
        .expect("related completed request");
    assert_eq!(completed.body["record"]["label"]["treatment"], "allow");
    assert_eq!(completed.body["record"]["effect"]["state"], "completed");
    assert_eq!(
        completed.body["record"]["effect"]["ending"]["final_write"],
        "failed"
    );
    let operation = Key::new(
        Table::Operations,
        vec![Field::String(format!("{:032x}", 2000 + extra * 10 + 3))],
    )
    .expect("related reply operation key");
    assert!(
        write
            .checked_row(&operation)
            .expect("related operation row")
            .is_some()
    );
    drop(write);
    request_core::serial::start_test_trace();
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let mut request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":source.id(),"record":source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    request
        .triage_decision(
            request_core::Decision {
                answer: json!({"outcome":"allow"}),
                reason: "fixture".to_owned(),
            },
            &registry,
        )
        .expect("service pending");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    write.commit().expect("filed request");
    // Keep the current row small while its own older history grows.
    for ordinal in 0..extra.saturating_sub(20) {
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("own history mutation");
        let prior = write
            .request(&id)
            .expect("checked own row")
            .expect("own request");
        super::super::stage_current_change(
            &mut write,
            Some(&prior),
            &request,
            &format!("{:032x}", 3000 + ordinal),
            None,
        )
        .expect("own history entry");
        write.commit().expect("own history committed");
    }
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("own history witness mutation");
    assert_eq!(
        write
            .request(&id)
            .expect("own history row")
            .expect("own request")
            .current["history_tip"],
        extra.saturating_sub(20)
    );
    drop(write);
    request_core::serial::start_test_trace();
    let mut filed_value = source.value().clone();
    filed_value["id"] = json!("R:1c");
    let filed_record =
        execute_command::door_record::DoorRecord::decode(filed_value).expect("entry filing record");
    let filed = Request::filed(
        "c".repeat(64),
        "door-before-effect".to_owned(),
        json!({"source_id":filed_record.id(),"record":filed_record.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        3,
    );
    request_core::serial::start_test_trace();
    review
        .addressed_change(
            &caller,
            &FixtureDomains,
            AddressedChange::File(&filed),
            &std::collections::BTreeMap::new(),
            &"7".repeat(32),
            Instant::now() + Duration::from_secs(30),
            |_| Ok(()),
        )
        .expect("entry filing");
    door_accesses(&mut accesses, "filing", &filed.id, &"7".repeat(32));
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("preimage mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    drop(write);
    let operation = "2".repeat(32);
    let envelope = json!({"schema":1,"command":"claim","operation_id":operation,
        "preimages":{id.clone():prior.current},
        "document":{"schema":1,"id":id,"claim":"executor"}});
    let input = serde_json::to_vec(&envelope).expect("closed envelope");
    let due = || Instant::now() + Duration::from_secs(30);
    assert_eq!(
        review
            .addressed_service(
                &caller,
                loop_entry,
                &FixtureDomains,
                &input,
                &DoorService,
                due(),
                |_| Ok(())
            )
            .expect_err("installed entry stays closed")
            .class,
        "request-store-unavailable"
    );
    let refusal = review
        .addressed_door_service(&caller, loop_entry, &FixtureDomains, &input, due(), |_| {
            Err(Error::new("requests-limit", "fixture admission refusal"))
        })
        .expect_err("admission refuses");
    assert_eq!(refusal.class, "requests-limit");
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("rollback read");
    assert_eq!(
        write.request(&id).expect("row").expect("request").current,
        prior.current
    );
    let outcome_key =
        Key::new(Table::Operations, vec![Field::String(operation)]).expect("operation key");
    assert!(
        write
            .checked_row(&outcome_key)
            .expect("checked outcome")
            .is_none()
    );
    drop(write);
    request_core::serial::start_test_trace();
    let first = review
        .addressed_door_service(&caller, loop_entry, &FixtureDomains, &input, due(), |_| {
            Ok(())
        })
        .expect("claim commit");
    door_accesses(&mut accesses, "claim", &id, &"2".repeat(32));
    assert_eq!(first["replayed"], false);
    assert_eq!(first["fresh_claim"], true);
    request_core::serial::start_test_trace();
    let replay = review
        .addressed_door_service(&caller, loop_entry, &FixtureDomains, &input, due(), |_| {
            panic!("replay has no admission")
        })
        .expect("saved replay");
    door_accesses(&mut accesses, "repeated request", &id, &"2".repeat(32));
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["fresh_claim"], false);
    let mut effect = source.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["ref_check"] = json!("not-applicable");
    for (number, command, document) in [
        (
            3,
            "effect",
            json!({"schema":1,"id":id,"claim":"executor","result":effect}),
        ),
        (
            4,
            "reply",
            json!({"schema":1,"id":id,"final_write":"failed"}),
        ),
    ] {
        let write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("next preimage");
        let current = write.request(&id).expect("checked row").expect("request");
        drop(write);
        let envelope = json!({"schema":1,"command":command,
            "operation_id":format!("{number:032x}"),
            "preimages":{id.clone():current.current},"document":document});
        request_core::serial::start_test_trace();
        let result = review
            .addressed_door_service(
                &caller,
                loop_entry,
                &FixtureDomains,
                &serde_json::to_vec(&envelope).expect("closed envelope"),
                due(),
                |_| Ok(()),
            )
            .expect("door command commit");
        door_accesses(&mut accesses, command, &id, &format!("{number:032x}"));
        assert_eq!(result["replayed"], false);
    }
    let other_id = "b".repeat(64);
    let mut other_value = source.value().clone();
    other_value["id"] = json!("R:1b");
    let other_source =
        execute_command::door_record::DoorRecord::decode(other_value).expect("other door record");
    let other = Request::filed(
        other_id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":other_source.id(),"record":other_source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        2,
    );
    let mut write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("other filing mutation");
    file_door_fixture(&mut write, &other, &other_source);
    write.commit().expect("other filed request");
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("withdrawal preimage");
    let before = write
        .request(&other_id)
        .expect("checked row")
        .expect("request");
    drop(write);
    let envelope = json!({"schema":1,"command":"withdraw","operation_id":"5".repeat(32),
        "preimages":{other_id.clone():before.current},
        "document":{"schema":1,"id":other_id,"effect":departure_effect(&other_source)}});
    request_core::serial::start_test_trace();
    let result = review
        .addressed_door_service(
            &caller,
            loop_entry,
            &FixtureDomains,
            &serde_json::to_vec(&envelope).expect("closed withdrawal"),
            due(),
            |_| Ok(()),
        )
        .expect("withdrawal commit");
    door_accesses(&mut accesses, "withdrawal", &other_id, &"5".repeat(32));
    assert_eq!(result["result"]["waiter_gone"], true);
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("decision preimage");
    let prior = write
        .request(&other_id)
        .expect("checked row")
        .expect("withdrawn request");
    drop(write);
    let decision = json!({"schema":1,"items":[{"id":other_id,"decision":{
        "answer":{"outcome":"allow"},"reason":"fixture"}}]});
    let expected = std::collections::BTreeMap::from([(other_id.clone(), prior.current)]);
    let operation = "6".repeat(32);
    request_core::serial::start_test_trace();
    let first = review
        .addressed_change(
            &caller,
            &FixtureDomains,
            AddressedChange::Triage(&decision),
            &expected,
            &operation,
            due(),
            |_| Ok(()),
        )
        .expect("door decision commit");
    door_accesses(&mut accesses, "decision", &other_id, &"6".repeat(32));
    request_core::serial::start_test_trace();
    let replay = review
        .addressed_change(
            &caller,
            &FixtureDomains,
            AddressedChange::Triage(&decision),
            &expected,
            &operation,
            due(),
            |_| panic!("decision replay has no admission"),
        )
        .expect("door decision replay");
    door_accesses(&mut accesses, "decision replay", &other_id, &"6".repeat(32));
    assert_eq!(replay, first);
    let marked_id = "d".repeat(64);
    let mut marked_value = source.value().clone();
    marked_value["id"] = json!("R:1d");
    let marked_record =
        execute_command::door_record::DoorRecord::decode(marked_value).expect("marked door record");
    let marked = Request::filed(
        marked_id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":marked_record.id(),"record":marked_record.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        4,
    );
    let mut write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("marked filing mutation");
    file_door_fixture(&mut write, &marked, &marked_record);
    write.commit().expect("marked request filed");
    for ordinal in 0..extra.saturating_sub(20).min(10) {
        let mut write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("marked history mutation");
        let prior = write
            .request(&marked_id)
            .expect("marked row")
            .expect("marked request");
        super::super::stage_current_change(
            &mut write,
            Some(&prior),
            &marked,
            &format!("{:032x}", 4000 + ordinal),
            None,
        )
        .expect("marked history entry");
        write.commit().expect("marked history committed");
    }
    let mut traced_change =
        |name: &'static str, command: AddressedChange<'_>, request_id: &str, operation: &str| {
            let write = store
                .begin_mutation_until(&domains, due(), Duration::from_millis(10))
                .expect("change preimage mutation");
            let before = write
                .request(request_id)
                .expect("checked row")
                .expect("request");
            drop(write);
            request_core::serial::start_test_trace();
            let result = review
                .addressed_change(
                    &caller,
                    &FixtureDomains,
                    command,
                    &std::collections::BTreeMap::from([(request_id.to_owned(), before.current)]),
                    operation,
                    due(),
                    |_| Ok(()),
                )
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            door_accesses(&mut accesses, name, request_id, operation);
            result
        };
    let mark = json!({"schema":1,"items":[{"id":marked_id,"mark_for_review":true}]});
    traced_change(
        "mark",
        AddressedChange::Triage(&mark),
        &marked_id,
        &"9".repeat(32),
    );
    let reviewed = traced_change(
        "review",
        AddressedChange::Review {
            id: &marked_id,
            now_ns: 1_800_000_000_000_000_000,
        },
        &marked_id,
        &"a".repeat(32),
    );
    let adjudication = json!({"schema":1,"id":marked_id,
        "review_id":reviewed["review"]["review_id"],
        "decision":{"answer":{"outcome":"allow"},"reason":"approved"}});
    traced_change(
        "adjudication",
        AddressedChange::Adjudicate(&adjudication),
        &marked_id,
        &"b".repeat(32),
    );
    drop(traced_change);
    let after_id = "e".repeat(64);
    let mut after_value = source.value().clone();
    after_value["id"] = json!("R:1e");
    let after_record = execute_command::door_record::DoorRecord::decode(after_value)
        .expect("after-effect door record");
    let after = Request::filed(
        after_id.clone(),
        "door-after-effect".to_owned(),
        json!({"source_id":after_record.id(),"record":after_record.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        5,
    );
    let mut write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("after-effect filing mutation");
    file_door_fixture(&mut write, &after, &after_record);
    write.commit().expect("after-effect request filed");
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("after-effect preimage mutation");
    let before = write
        .request(&after_id)
        .expect("checked row")
        .expect("after-effect request");
    drop(write);
    let mut after_effect = after_record.value()["effect"].clone();
    after_effect["state"] = json!("completed");
    after_effect["ref_check"] = json!("not-applicable");
    let envelope = json!({"schema":1,"command":"effect","operation_id":"d".repeat(32),
        "preimages":{after_id.clone():before.current},
        "document":{"schema":1,"id":after_id,"claim":null,"result":after_effect}});
    request_core::serial::start_test_trace();
    review
        .addressed_door_service(
            &caller,
            loop_entry,
            &FixtureDomains,
            &serde_json::to_vec(&envelope).expect("after-effect envelope"),
            due(),
            |_| Ok(()),
        )
        .expect("after-effect effect");
    door_accesses(
        &mut accesses,
        "after-effect effect",
        &after_id,
        &"d".repeat(32),
    );
    accesses
}

#[cfg(unix)]
fn waiting_compute_record() -> execute_command::door_record::DoorRecord {
    let mut value = waiting_door_record().value().clone();
    value["class"] = json!("compute");
    value["operation"] = json!("compute");
    value["shape_key"] = json!("compute:cargo test");
    value["effect"]["compute"] = json!({
        "words":["cargo","--locked","test"],"checkout_path":null,
        "checkout_ref":null,"checkout_commit":null,"wrapper_exit_status":null,
        "wrapper_wall_seconds":null,"wrapper_user_cpu_seconds":null,
        "wrapper_system_cpu_seconds":null,"preparation_wall_seconds":null,
        "tree_clean":null,"tree_change_count":null,"discarded":null
    });
    execute_command::door_record::DoorRecord::decode(value).expect("compute record")
}

/// ´test:unit:door-owner-compute-withdrawal-repeat-normalizes-once´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Withdrawal replay and claimed-result reply share the compute source.
fn door_owner_compute_withdrawal_repeat_normalizes_once() {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_compute_record();
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":source.id(),"record":source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    write.commit().expect("filed request");
    let mut effect = departure_effect(&source);
    effect
        .as_object_mut()
        .expect("effect object")
        .remove("compute");
    let command = ValidatedServiceCommand::parse(
        ServiceAction::DoorWithdraw,
        &json!({"schema":1,"id":id,"effect":effect}),
    )
    .expect("withdrawal document");
    for sequence in 2..=3 {
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("withdrawal mutation");
        let before = write.request(&id).expect("checked row").expect("request");
        let operation = format!("{sequence:032x}");
        let mut stage = OwnerStage::new(&mut write, &operation);
        stage
            .stage_service(&DoorService, &command, Some(&before))
            .expect("normalized withdrawal");
        drop(stage);
        write.commit().expect("withdrawal commit");
    }
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("read mutation");
    let current = write.request(&id).expect("checked row").expect("request");
    assert_eq!(current.current["history_tip"], 1);
    assert_eq!(
        current.body["record"]["effect"]["compute"],
        source.value()["effect"]["compute"]
    );
    assert_eq!(current.current["service_result"], Value::Null);
    drop(write);

    let other_id = "b".repeat(64);
    let mut other_value = source.value().clone();
    other_value["id"] = json!("R:1b");
    let other_source = execute_command::door_record::DoorRecord::decode(other_value)
        .expect("other compute record");
    let mut other = Request::filed(
        other_id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":other_source.id(),"record":other_source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        2,
    );
    other
        .triage_decision(
            request_core::Decision {
                answer: json!({"outcome":"allow"}),
                reason: "fixture".to_owned(),
            },
            &registry,
        )
        .expect("service pending");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("other filing mutation");
    file_door_fixture(&mut write, &other, &other_source);
    write.commit().expect("other filing");
    let claim = ValidatedServiceCommand::parse(
        ServiceAction::DoorClaim,
        &json!({"schema":1,"id":other_id,"claim":"executor"}),
    )
    .expect("claim");
    let mut effect = departure_effect(&other_source);
    effect
        .as_object_mut()
        .expect("effect object")
        .remove("compute");
    let effect = ValidatedServiceCommand::parse(
        ServiceAction::DoorEffect,
        &json!({"schema":1,"id":other_id,"claim":"executor","result":effect}),
    )
    .expect("effect");
    let reply = ValidatedServiceCommand::parse(
        ServiceAction::DoorReply,
        &json!({"schema":1,"id":other_id,"final_write":"failed"}),
    )
    .expect("reply");
    for (number, command) in [claim, effect, reply].iter().enumerate() {
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("claimed compute mutation");
        let before = write
            .request(&other_id)
            .expect("checked row")
            .expect("request");
        let operation = format!("{:032x}", number + 4);
        let mut stage = OwnerStage::new(&mut write, &operation);
        stage
            .stage_service(&DoorService, command, Some(&before))
            .expect("claimed compute transition");
        drop(stage);
        write.commit().expect("claimed compute commit");
    }
}

/// ´test:unit:door-reply-association-agrees-with-request-core´
#[test]
fn door_reply_association_agrees_with_request_core() {
    let result = json!({"outcome":"refused","reason":"waiter-gone","performed":false});
    assert!(request_core::is_waiter_gone_completion(&result));
    assert!(execute_command::record::is_waiter_gone_completion(&result));
    assert_eq!(
        execute_command::record::DoorReplyAssociation::from_checked_row(
            "door-before-effect",
            Some("departed:request"),
            Some(&result),
            true
        ),
        Ok(execute_command::record::DoorReplyAssociation::Withdrawal)
    );
    let changed = json!({"outcome":"refused","reason":"waiter-gone","performed":true});
    assert!(!request_core::is_waiter_gone_completion(&changed));
    assert!(!execute_command::record::is_waiter_gone_completion(
        &changed
    ));
}

/// ´test:unit:door-owner-refuses-changed-record-source´
#[cfg(unix)]
#[test]
fn door_owner_refuses_changed_record_source() {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":source.id(),"record":source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    write.commit().expect("filed request");
    let mut changed = source.value().clone();
    changed["worker_uid"] = json!(3001);
    let changed =
        execute_command::door_record::DoorRecord::decode(changed).expect("changed decoded record");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("changed source mutation");
    let before = write.request(&id).expect("checked row").expect("request");
    let mut next = checked_request(&before).expect("domain request");
    next.body["record"] = changed.value().clone();
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    let error = stage
        .stage_door_record(&before, &next, &changed)
        .expect_err("immutable source change");
    assert_eq!(error.class, "requests-source-conflict");
    assert!(stage.finish().is_err());
}

#[cfg(unix)]
fn file_door_fixture(
    write: &mut Mutation<'_>,
    request: &Request,
    record: &execute_command::door_record::DoorRecord,
) {
    let ordinal =
        stage_current_change(write, None, request, &"1".repeat(32), None).expect("initial request");
    super::super::contribution::stage(write, &request.id, None, record, ordinal, false)
        .expect("initial contribution");
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)] // Independently recount every stored shape field and group.
fn assert_door_recount(write: &Mutation<'_>, ids: &[String]) {
    let mode_key = Key::new(
        Table::Policy,
        vec![
            Field::String("mode".to_owned()),
            Field::String("class".to_owned()),
            Field::String("git".to_owned()),
        ],
    )
    .expect("class mode key");
    let setting = write
        .checked_row(&mode_key)
        .expect("class mode row")
        .and_then(|row| {
            row["settings"]
                .as_array()
                .and_then(|settings| settings.last().cloned())
        });
    let mut counts = serde_json::to_value(execute_command::learning::ShapeCounts::default())
        .expect("zero shape counts");
    let mut history = Vec::new();
    let mut citations = Vec::new();
    let mut allow = 0;
    let mut refuse = 0;
    let mut corrections = 0_u64;
    let mut unpublished = 0_u64;
    let mut pending = 0_u64;
    for id in ids {
        let current = write.request(id).expect("checked row").expect("request");
        let request = checked_request(&current).expect("checked domain request");
        pending += u64::from(request.state.pending());
        let record =
            execute_command::door_record::DoorRecord::decode(current.body["record"].clone())
                .expect("checked door record");
        let value = record.value();
        unpublished += u64::from(value["state"].is_null() && value["effect"]["state"] != "pending");
        let prediction = value["would_do"]["decision"].as_str();
        let treatment = value["label"]["treatment"].as_str();
        if value["mode"] == "enforce"
            && value["state"] == "adjudicated"
            && matches!(prediction, Some("allow" | "refuse"))
            && matches!(treatment, Some("allow" | "refuse"))
            && prediction != treatment
        {
            let unresolved = setting.as_ref().is_none_or(|setting| {
                if setting["mode"] == "audit" {
                    return false;
                }
                let labelled = value["label"]["at"].as_str().and_then(|text| {
                    text.parse::<u128>()
                        .ok()
                        .or_else(|| request_core::parse_utc_time(text).map(u128::from))
                });
                let set_at = setting["set_at"]
                    .as_str()
                    .and_then(|text| text.parse::<u128>().ok());
                labelled.zip(set_at).is_none_or(|(label, set)| label >= set)
            });
            corrections += u64::from(unresolved);
        }
        let mut increment = |field: &str| {
            counts[field] = Value::from(counts[field].as_u64().expect("count") + 1);
        };
        increment("requests");
        increment(
            match value["would_do"]["decision"].as_str().expect("prediction") {
                "allow" => "would_allow",
                "refuse" => "would_refuse",
                "refer" => "would_refer",
                _ => "would_undecided",
            },
        );
        increment(match value["effect"]["state"].as_str().expect("effect") {
            "completed" => "effect_completed",
            "refused" => "effect_refused",
            "interrupted" => "effect_interrupted",
            "not-started" => "effect_not_started",
            "incomplete" => "effect_incomplete",
            "unknown" => "effect_unknown",
            _ => "effect_pending",
        });
        if let Some(treatment) = value["label"]["treatment"].as_str() {
            match treatment {
                "allow" => {
                    increment("labels_allow");
                    allow += 1;
                }
                "refuse" => {
                    increment("labels_refuse");
                    refuse += 1;
                }
                _ => panic!("closed treatment"),
            }
            increment(if value["would_do"]["decision"] == treatment {
                "agreements"
            } else {
                "corrections"
            });
            citations.insert(0, json!(id));
        }
        history.push(json!({"id":id,"filed_at":value["filed_at"],
            "would_do":value["would_do"],"label":value["label"]}));
    }
    history.sort_by(|a, b| {
        b["filed_at"]
            .as_str()
            .cmp(&a["filed_at"].as_str())
            .then_with(|| b["id"].as_str().cmp(&a["id"].as_str()))
    });
    let expected_group = json!({"allow":allow,"refuse":refuse,
        "history":history,"citations":citations});
    let shape_key = Key::new(
        Table::Shapes,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
        ],
    )
    .expect("shape key");
    let shape = write
        .checked_row(&shape_key)
        .expect("shape row")
        .expect("shape");
    assert_eq!(shape["counts"], counts);
    let policy_key = Key::new(
        Table::Policy,
        vec![
            Field::String("learned".to_owned()),
            Field::String(String::new()),
            Field::String(String::new()),
        ],
    )
    .expect("learned policy key");
    let policy = write
        .checked_row(&policy_key)
        .expect("policy row")
        .expect("policy");
    if policy["available"] == true {
        assert_eq!(shape["learned"], expected_group);
        let group_key =
            serde_json::to_string(&["git", "git-upload", "git:upload"]).expect("group key");
        let encoded_key = serde_json::to_string(&group_key).expect("encoded group key");
        let group_bytes = serde_json::to_vec(&expected_group).expect("encoded group");
        assert_eq!(policy["group_count"], 1);
        assert_eq!(
            policy["index_bytes"],
            json!(24 + encoded_key.len() + 1 + group_bytes.len())
        );
    }
    let class_key = Key::new(
        Table::Policy,
        vec![
            Field::String("class".to_owned()),
            Field::String("git".to_owned()),
            Field::String(String::new()),
        ],
    )
    .expect("class key");
    let class = write
        .checked_row(&class_key)
        .expect("class row")
        .expect("class");
    assert_eq!(class["live"], ids.len());
    assert_eq!(class["corrections"], corrections);
    assert_eq!(class["unpublished"], unpublished);
    let run_key = Key::new(Table::Runs, vec![Field::String("R".to_owned())]).expect("run key");
    let run = write.checked_row(&run_key).expect("run row").expect("run");
    assert_eq!(run["live"], ids.len());
    assert_eq!(run["pending"], pending);
    assert_eq!(run["corrections"], corrections);
    assert_eq!(run["unpublished"], unpublished);
    for id in ids {
        let key = Key::new(
            Table::ShapeMembers,
            vec![
                Field::String("git".to_owned()),
                Field::String("git-upload".to_owned()),
                Field::String("git:upload".to_owned()),
                Field::String(id.clone()),
            ],
        )
        .expect("membership key");
        assert_eq!(write.checked_row(&key), Ok(Some(Value::Null)));
    }
}

#[cfg(unix)]
fn assert_committed_door_recount(
    store: &request_core::serial::Opened,
    domains: &KindSchemas<'_, '_>,
    ids: &[String],
) {
    let write = store
        .begin_mutation_until(
            domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("recount mutation");
    assert_door_recount(&write, ids);
}

#[cfg(unix)]
fn unrelated_door_fixture() -> (String, Request, execute_command::door_record::DoorRecord) {
    let id = "b".repeat(64);
    let mut value = waiting_door_record().value().clone();
    value["id"] = json!("R:1b");
    value["filed_at"] = json!("2");
    let record =
        execute_command::door_record::DoorRecord::decode(value).expect("unrelated door record");
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":record.id(),"record":record.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        2,
    );
    (id, request, record)
}

/// ´test:unit:door-owner-recounts-moving-corrections-and-unpublished´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Both moving counters are checked after every committed transition.
fn door_owner_recounts_moving_corrections_and_unpublished() {
    use execute_command::{door_record::ModeSetting, policy::DoorMode};
    let directory = FixtureRoot::new();
    let journal = Journal::from_registered_root(directory.path(), Scope::Loop)
        .expect("registered fixture root");
    let root = journal.root_descriptor().expect("registered descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let review =
        Journal::from_registered_descriptor_for_review(root, directory.path(), Scope::Loop);
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let entry = format!(
        "LOOP_NAME=alpha\nLOOP_CWD=/workspace/project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
        directory.path().display()
    );
    let entries = std::collections::BTreeMap::from([("alpha.env".to_owned(), entry.into_bytes())]);
    let role_registry = crate::parse_registry(b"alpha.env\n", &entries);
    let caller = crate::role::resolve_role(
        Some(&role_registry),
        0,
        "main",
        "/workspace/project",
        None,
        false,
    );
    let loop_entry = caller.entry().expect("registered caller");
    let due = || Instant::now() + Duration::from_secs(30);
    let correction_id = "a".repeat(64);
    let unpublished_id = "b".repeat(64);
    let setting = ModeSetting::first(
        DoorMode::Enforce,
        DoorMode::Allow,
        "owner",
        "correction fixture",
        "1",
    )
    .expect("enforced setting");
    let mut correction = waiting_door_record().value().clone();
    correction["mode"] = json!("enforce");
    correction["floor"] = json!("allow");
    correction["class_setting"] = setting.value().clone();
    correction["loop_setting"] = setting.value().clone();
    correction["would_do"]["decision"] = json!("refuse");
    let correction = execute_command::door_record::DoorRecord::decode(correction)
        .expect("enforced correction record");
    let mut unpublished = waiting_door_record().value().clone();
    unpublished["id"] = json!("R:1b");
    unpublished["filed_at"] = json!("2");
    unpublished["state"] = Value::Null;
    let unpublished = execute_command::door_record::DoorRecord::decode(unpublished)
        .expect("unpublished intent record");
    for (number, id, kind, record) in [
        (1, &correction_id, "door-before-effect", &correction),
        (2, &unpublished_id, "door-after-effect", &unpublished),
    ] {
        let request = Request::filed(
            id.clone(),
            kind.to_owned(),
            json!({"source_id":record.id(),"record":record.value()}),
            "worker".to_owned(),
            "R".to_owned(),
            number,
        );
        review
            .addressed_change(
                &caller,
                &FixtureDomains,
                AddressedChange::File(&request),
                &std::collections::BTreeMap::new(),
                &format!("{number:032x}"),
                due(),
                |_| Ok(()),
            )
            .expect("filed through owner entry");
    }
    let mut write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("class setting mutation");
    write
        .set_mode(Some("git"), None, &json!({"settings":[setting.value()]}))
        .expect("class mode setting");
    write.commit().expect("class mode committed");
    let ids = [correction_id.clone(), unpublished_id.clone()];
    assert_committed_door_recount(&store, &domains, &ids);
    let apply = |command: AddressedChange<'_>, id: &str, operation: &str| {
        let write = store
            .begin_mutation_until(&domains, due(), Duration::from_millis(10))
            .expect("preimage mutation");
        let before = write.request(id).expect("checked row").expect("request");
        drop(write);
        let answer = review
            .addressed_change(
                &caller,
                &FixtureDomains,
                command,
                &std::collections::BTreeMap::from([(id.to_owned(), before.current)]),
                operation,
                due(),
                |_| Ok(()),
            )
            .expect("owner transition");
        assert_committed_door_recount(&store, &domains, &ids);
        answer
    };
    let mark = json!({"schema":1,"items":[{"id":correction_id,"mark_for_review":true}]});
    apply(
        AddressedChange::Triage(&mark),
        &correction_id,
        &"3".repeat(32),
    );
    let reviewed = apply(
        AddressedChange::Review {
            id: &correction_id,
            now_ns: 1_800_000_000_000_000_000,
        },
        &correction_id,
        &"4".repeat(32),
    );
    let adjudication = json!({"schema":1,"id":correction_id,
        "review_id":reviewed["review"]["review_id"],
        "decision":{"answer":{"outcome":"allow"},"reason":"correction"}});
    apply(
        AddressedChange::Adjudicate(&adjudication),
        &correction_id,
        &"5".repeat(32),
    );
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("evidence read mutation");
    let source_key = Key::new(
        Table::LearnedEvidence,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
            Field::String("allow".to_owned()),
            Field::String(correction_id),
        ],
    )
    .expect("evidence key");
    assert!(
        write
            .checked_row(&source_key)
            .expect("evidence row")
            .is_some()
    );
    drop(write);
    let write = store
        .begin_mutation_until(&domains, due(), Duration::from_millis(10))
        .expect("effect preimage mutation");
    let before = write
        .request(&unpublished_id)
        .expect("checked row")
        .expect("unpublished request");
    drop(write);
    let mut effect = unpublished.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["ref_check"] = json!("not-applicable");
    let envelope = json!({"schema":1,"command":"effect","operation_id":"6".repeat(32),
        "preimages":{unpublished_id.clone():before.current},
        "document":{"schema":1,"id":unpublished_id,"claim":null,"result":effect}});
    review
        .addressed_door_service(
            &caller,
            loop_entry,
            &FixtureDomains,
            &serde_json::to_vec(&envelope).expect("effect envelope"),
            due(),
            |_| Ok(()),
        )
        .expect("effect through owner entry");
    assert_committed_door_recount(&store, &domains, &ids);
    let decision = json!({"schema":1,"items":[{"id":unpublished_id,
        "decision":{"answer":{"outcome":"allow"},"reason":"publish"}}]});
    apply(
        AddressedChange::Triage(&decision),
        &unpublished_id,
        &"7".repeat(32),
    );
}

/// ´test:unit:door-owner-stages-changed-body-as-new-payload´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Keep the claim, refused withdrawal, effect, reply and retry in one fixture.
fn door_owner_stages_changed_body_as_new_payload() {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let (other_id, other, other_source) = unrelated_door_fixture();
    let body = json!({"source_id":source.id(),"record":source.value()});
    let mut request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        body.clone(),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    request
        .triage_decision(
            request_core::Decision {
                answer: json!({"outcome":"allow"}),
                reason: "fixture".to_owned(),
            },
            &registry,
        )
        .expect("service pending");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    file_door_fixture(&mut write, &other, &other_source);
    write.commit().expect("filed request");
    let ids = [id.clone(), other_id];
    assert_committed_door_recount(&store, &domains, &ids);

    let claim = ValidatedServiceCommand::parse(
        ServiceAction::DoorClaim,
        &json!({"schema":1,"id":id,"claim":"executor"}),
    )
    .expect("closed claim");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("claim mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&DoorService, &claim, Some(&prior))
        .expect("claim stage");
    drop(stage);
    write.commit().expect("claim commit");
    assert_committed_door_recount(&store, &domains, &ids);

    let withdrawal = ValidatedServiceCommand::parse(
        ServiceAction::DoorWithdraw,
        &json!({"schema":1,"id":id,"effect":departure_effect(&source)}),
    )
    .expect("closed withdrawal");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("conflicting withdrawal mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    let operation = "6".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    assert!(
        stage
            .stage_service(&DoorService, &withdrawal, Some(&prior))
            .is_err()
    );
    drop(stage);
    drop(write);

    let mut effect = source.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["ref_check"] = json!("not-applicable");
    let command = ValidatedServiceCommand::parse(
        ServiceAction::DoorEffect,
        &json!({"schema":1,"id":id,"claim":"executor","result":effect}),
    )
    .expect("closed effect");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("effect mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    assert_eq!(prior.current["history_tip"], 1);
    assert_eq!(prior.body["record"]["effect"]["state"], "pending");
    let operation = "3".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&DoorService, &command, Some(&prior))
        .expect("effect stage");
    drop(stage);
    write.commit().expect("effect commit");
    assert_committed_door_recount(&store, &domains, &ids);
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("read mutation");
    let current = write.request(&id).expect("checked row").expect("request");
    assert_eq!(current.current["body"], "body/2");
    assert_eq!(current.current["history_tip"], 2);
    let original = Key::new(
        Table::Payloads,
        vec![
            Field::String(id.clone()),
            Field::String("body/0".to_owned()),
        ],
    )
    .expect("original key");
    assert_eq!(write.checked_row(&original), Ok(Some(body)));
    assert_eq!(current.body["record"]["effect"]["state"], "completed");

    let reply = ValidatedServiceCommand::parse(
        ServiceAction::DoorReply,
        &json!({"schema":1,"id":id,"final_write":"failed"}),
    )
    .expect("closed reply");
    drop(write);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("reply mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    let operation = "4".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&DoorService, &reply, Some(&prior))
        .expect("reply stage");
    drop(stage);
    write.commit().expect("reply commit");
    assert_committed_door_recount(&store, &domains, &ids);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("unchanged reply mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    let operation = "8".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    let unchanged = stage
        .stage_service(&DoorService, &reply, Some(&prior))
        .expect("identical reply is a retry");
    assert!(unchanged.unchanged_retry);
    assert!(!stage.has_staged(&id));
    let (staged_ids, outcomes) = stage.finish().expect("unchanged retry stage");
    assert!(staged_ids.is_empty() && outcomes.is_empty());
    drop(write);
    let conflicting_reply = ValidatedServiceCommand::parse(
        ServiceAction::DoorReply,
        &json!({"schema":1,"id":id,"final_write":"succeeded-locally"}),
    )
    .expect("closed conflicting reply");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("conflicting reply mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    let operation = "7".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    assert!(
        stage
            .stage_service(&DoorService, &conflicting_reply, Some(&prior))
            .is_err()
    );
    drop(stage);
    drop(write);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("retry mutation");
    let prior = write.request(&id).expect("checked row").expect("request");
    assert_eq!(
        prior.body["record"]["effect"]["ending"]["final_write"],
        "failed"
    );
    let operation = "5".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&DoorService, &command, Some(&prior))
        .expect("effect retry after reply");
    drop(stage);
    write.commit().expect("effect retry commit");
    assert_committed_door_recount(&store, &domains, &ids);

    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("unrelated decision mutation");
    let before = write
        .request(&ids[1])
        .expect("checked row")
        .expect("request");
    let mut next = checked_request(&before).expect("domain request");
    next.triage_decision(
        request_core::Decision {
            answer: json!({"outcome":"allow"}),
            reason: "accepted".to_owned(),
        },
        &registry,
    )
    .expect("unrelated decision");
    let operation = "8".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_door_decided(&before, &next)
        .expect("unrelated decision stage");
    drop(stage);
    write.commit().expect("unrelated decision commit");
    assert_committed_door_recount(&store, &domains, &ids);
}

/// ´test:unit:door-owner-projects-decision-with-learned-source´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Filing, decision and non-label claim share one source witness.
fn door_owner_projects_decision_with_learned_source() {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let (other_id, other, other_source) = unrelated_door_fixture();
    let body = json!({"source_id":source.id(),"record":source.value()});
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        body,
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    file_door_fixture(&mut write, &other, &other_source);
    write.commit().expect("filed request");
    let ids = [id.clone(), other_id];
    assert_committed_door_recount(&store, &domains, &ids);

    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("decision mutation");
    let before = write.request(&id).expect("checked row").expect("request");
    let mut next = checked_request(&before).expect("domain request");
    next.triage_decision(
        request_core::Decision {
            answer: json!({"outcome":"allow"}),
            reason: "accepted".to_owned(),
        },
        &registry,
    )
    .expect("decision");
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_door_decided(&before, &next)
        .expect("projected decision");
    drop(stage);
    write.commit().expect("decision commit");
    assert_committed_door_recount(&store, &domains, &ids);

    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("read mutation");
    let current = write.request(&id).expect("checked row").expect("request");
    assert_eq!(current.current["body"], "body/1");
    assert_eq!(current.body["record"]["label"]["treatment"], "allow");
    let key = Key::new(
        Table::LearnedEvidence,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
            Field::String("allow".to_owned()),
            Field::String(id.clone()),
        ],
    )
    .expect("source key");
    assert_eq!(
        write.checked_row(&key),
        Ok(Some(json!({"source":{
            "request_id":"a".repeat(64),"ordinal":1
        }})))
    );
    drop(write);
    let claim = ValidatedServiceCommand::parse(
        ServiceAction::DoorClaim,
        &json!({"schema":1,"id":id,"claim":"executor"}),
    )
    .expect("closed claim");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("non-label mutation");
    let before = write.request(&id).expect("checked row").expect("request");
    let operation = "3".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&DoorService, &claim, Some(&before))
        .expect("claim stage");
    drop(stage);
    write.commit().expect("claim commit");
    assert_committed_door_recount(&store, &domains, &ids);
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("source read");
    assert_eq!(
        write.checked_row(&key),
        Ok(Some(json!({"source":{
            "request_id":id,"ordinal":1
        }})))
    );
}

/// ´test:unit:door-owner-learned-capacity-keeps-canonical-evidence´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Filing, capacity exhaustion and retained evidence share one store.
fn door_owner_learned_capacity_keeps_canonical_evidence() {
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        json!({"source_id":source.id(),"record":source.value()}),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    file_door_fixture(&mut write, &request, &source);
    write.commit().expect("filed request");
    assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
    let policy_key = Key::new(
        Table::Policy,
        vec![
            Field::String("learned".to_owned()),
            Field::String(String::new()),
            Field::String(String::new()),
        ],
    )
    .expect("learned policy key");
    let shape_key = Key::new(
        Table::Shapes,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
        ],
    )
    .expect("shape key");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("capacity fixture mutation");
    let before_policy = write
        .checked_row(&policy_key)
        .expect("policy row")
        .expect("policy");
    let prior_group = write
        .checked_row(&shape_key)
        .expect("shape row")
        .expect("shape")["learned"]
        .clone();
    let mut at_limit = before_policy.clone();
    at_limit["index_bytes"] = json!(4_194_304);
    write
        .set_learned_policy(&before_policy, &at_limit)
        .expect("capacity fixture");
    write.commit().expect("capacity fixture commit");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("decision mutation");
    let before = write.request(&id).expect("checked row").expect("request");
    let mut next = checked_request(&before).expect("domain request");
    next.triage_decision(
        request_core::Decision {
            answer: json!({"outcome":"allow"}),
            reason: "accepted".to_owned(),
        },
        &registry,
    )
    .expect("decision");
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_door_decided(&before, &next)
        .expect("decision with unavailable learning");
    drop(stage);
    write.commit().expect("decision commit");
    assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("read mutation");
    let current = write.request(&id).expect("checked row").expect("request");
    assert_eq!(current.body["record"]["label"]["treatment"], "allow");
    let evidence_key = Key::new(
        Table::LearnedEvidence,
        vec![
            Field::String("git".to_owned()),
            Field::String("git-upload".to_owned()),
            Field::String("git:upload".to_owned()),
            Field::String("allow".to_owned()),
            Field::String(id.clone()),
        ],
    )
    .expect("canonical evidence key");
    assert_eq!(
        write.checked_row(&evidence_key),
        Ok(Some(json!({"source":{
            "request_id":id,"ordinal":1
        }})))
    );
    assert_eq!(
        write
            .checked_row(&shape_key)
            .expect("shape row")
            .expect("shape")["learned"],
        prior_group
    );
    assert_eq!(
        write
            .checked_row(&policy_key)
            .expect("policy row")
            .expect("policy"),
        json!({"available":false,"reason":"index byte capacity","group_count":null,"index_bytes":null})
    );
}

#[cfg(unix)]
fn departure_effect(source: &execute_command::door_record::DoorRecord) -> Value {
    let mut effect = source.value()["effect"].clone();
    effect["state"] = json!("interrupted");
    effect["reason"] = json!("door-abandoned");
    effect["ref_check"] = json!("unrecorded");
    effect["ending"]["cause"] = json!("abandoned");
    effect
}

#[cfg(unix)]
fn reply_to_departed(
    store: &request_core::serial::Opened,
    domains: &KindSchemas<'_, '_>,
    id: &str,
    operation: &str,
) {
    let reply = ValidatedServiceCommand::parse(
        ServiceAction::DoorReply,
        &json!({"schema":1,"id":id,"final_write":"failed"}),
    )
    .expect("closed reply");
    let mut write = store
        .begin_mutation_until(
            domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("reply mutation");
    let prior = write.request(id).expect("checked row").expect("request");
    let mut stage = OwnerStage::new(&mut write, operation);
    stage
        .stage_service(&DoorService, &reply, Some(&prior))
        .expect("departed reply");
    drop(stage);
    write.commit().expect("departed reply commit");
}

/// ´test:unit:door-owner-completes-departure-in-either-order´
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // Both orderings use the same setup and replay assertion.
fn door_owner_completes_departure_in_either_order() {
    for decision_first in [true, false] {
        let directory = FixtureRoot::new();
        let root = File::open(directory.path()).expect("registered fixture descriptor");
        let registry = kinds();
        let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
        request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
            .expect("checked empty store");
        let store = request_core::serial::open(&root).expect("checked store");
        let domains = KindSchemas::new(&registry, &FixtureDomains);
        let id = "a".repeat(64);
        let source = waiting_door_record();
        let request = Request::filed(
            id.clone(),
            "door-before-effect".to_owned(),
            json!({"source_id":source.id(),"record":source.value()}),
            "worker".to_owned(),
            "R".to_owned(),
            1,
        );
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("filing mutation");
        file_door_fixture(&mut write, &request, &source);
        write.commit().expect("filed request");
        assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
        let mut refused_effect = departure_effect(&source);
        refused_effect["reason"] = json!("door-disconnect-refusal");
        refused_effect["exit_status"] = json!(125);
        let withdrawal = ValidatedServiceCommand::parse(
            ServiceAction::DoorWithdraw,
            &json!({"schema":1,"id":id,"effect":refused_effect}),
        )
        .expect("closed withdrawal");
        let mut performed = departure_effect(&source);
        performed["state"] = json!("completed");
        let invalid = ValidatedServiceCommand::parse(
            ServiceAction::DoorWithdraw,
            &json!({"schema":1,"id":id,"effect":performed}),
        )
        .expect("closed performed document");
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("invalid withdrawal mutation");
        let before = write.request(&id).expect("checked row").expect("request");
        let operation = "d".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        assert!(
            stage
                .stage_service(&DoorService, &invalid, Some(&before))
                .is_err()
        );
        assert!(stage.finish().is_err());
        drop(write);
        assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));

        for (index, decide) in [decision_first, !decision_first].into_iter().enumerate() {
            let mut write = store
                .begin_mutation_until(
                    &domains,
                    Instant::now() + Duration::from_secs(30),
                    Duration::from_millis(10),
                )
                .expect("departure mutation");
            let before = write.request(&id).expect("checked row").expect("request");
            let operation = format!("{:032x}", index + 2);
            let mut stage = OwnerStage::new(&mut write, &operation);
            if decide {
                let mut next = checked_request(&before).expect("domain request");
                next.triage_decision(
                    request_core::Decision {
                        answer: json!({"outcome":"allow"}),
                        reason: "accepted".to_owned(),
                    },
                    &registry,
                )
                .expect("decision");
                stage
                    .stage_door_decided(&before, &next)
                    .expect("projected decision");
            } else {
                stage
                    .stage_service(&DoorService, &withdrawal, Some(&before))
                    .expect("withdrawal stage");
            }
            drop(stage);
            write.commit().expect("departure commit");
            assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
            if !decide {
                reply_to_departed(&store, &domains, &id, &format!("{:032x}", index + 10));
                assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
            }
        }
        reply_to_departed(&store, &domains, &id, &"f".repeat(32));
        assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("read mutation");
        let current = write.request(&id).expect("checked row").expect("request");
        let completed = checked_request(&current).expect("domain request");
        assert_eq!(completed.state, State::Completed);
        assert!(completed.waiter_gone);
        assert_eq!(
            completed.service_claim.as_deref(),
            Some(format!("departed:{id}").as_str())
        );
        assert!(
            completed
                .service_result
                .as_ref()
                .is_some_and(request_core::is_waiter_gone_completion)
        );
        assert_eq!(current.body["record"]["effect"]["state"], "interrupted");
        assert_eq!(
            current.body["record"]["effect"]["ending"]["final_write"],
            "failed"
        );
        let effect = ValidatedServiceCommand::parse(
            ServiceAction::DoorEffect,
            &json!({"schema":1,"id":id,"claim":"executor","result":departure_effect(&source)}),
        )
        .expect("closed effect");
        let operation = "e".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        assert!(
            stage
                .stage_service(&DoorService, &effect, Some(&current))
                .is_err()
        );
        assert!(stage.finish().is_err());
        drop(write);
        assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
        let mut write = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("replay mutation");
        let current = write.request(&id).expect("checked row").expect("request");
        let previous_tip = current.current["history_tip"].clone();
        let operation = "4".repeat(32);
        let mut stage = OwnerStage::new(&mut write, &operation);
        stage
            .stage_service(&DoorService, &withdrawal, Some(&current))
            .expect("identical withdrawal replay");
        drop(stage);
        write.commit().expect("replay commit");
        assert_committed_door_recount(&store, &domains, std::slice::from_ref(&id));
        let read = store
            .begin_mutation_until(
                &domains,
                Instant::now() + Duration::from_secs(30),
                Duration::from_millis(10),
            )
            .expect("post replay read");
        assert_eq!(
            read.request(&id)
                .expect("checked row")
                .expect("request")
                .current["history_tip"],
            previous_tip
        );
    }
}

/// ´test:unit:door-owner-late-source-refusal-rolls-back-payload-and-history´
#[cfg(unix)]
#[test]
fn door_owner_late_source_refusal_rolls_back_payload_and_history() {
    use execute_command::door_record::{DoorDecision, DoorProjection};
    let directory = FixtureRoot::new();
    let root = File::open(directory.path()).expect("registered fixture descriptor");
    let registry = kinds();
    let names: Vec<_> = registry.iter().map(|kind| kind.name).collect();
    request_core::serial::initialize_empty(&root, &names, &FixtureDomains)
        .expect("checked empty store");
    let store = request_core::serial::open(&root).expect("checked store");
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let id = "a".repeat(64);
    let source = waiting_door_record();
    let outcome = json!("allow");
    let labelled = source
        .project(
            &source,
            DoorProjection {
                common_id: &id,
                marked: false,
                review_id: None,
                review_at: None,
                decision: Some(DoorDecision {
                    outcome: &outcome,
                    reason: "accepted",
                    adjudicated: false,
                }),
                at: "2026-12-25T00:00:00.000000000Z",
            },
        )
        .expect("labelled fixture");
    let body = json!({"source_id":source.id(),"record":labelled.value()});
    let request = Request::filed(
        id.clone(),
        "door-before-effect".to_owned(),
        body.clone(),
        "worker".to_owned(),
        "R".to_owned(),
        1,
    );
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("filing mutation");
    stage_current_change(&mut write, None, &request, &"1".repeat(32), None)
        .expect("initial request");
    write.commit().expect("filed request");

    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("decision mutation");
    let before = write.request(&id).expect("checked row").expect("request");
    let mut next = checked_request(&before).expect("domain request");
    next.triage_decision(
        request_core::Decision {
            answer: json!({"outcome":"allow"}),
            reason: "accepted".to_owned(),
        },
        &registry,
    )
    .expect("decision");
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    let error = stage
        .stage_door_decided(&before, &next)
        .expect_err("missing prior source");
    assert_eq!(error.class, "request-store-integrity");
    drop(stage);
    drop(write);

    let write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("read mutation");
    let current = write.request(&id).expect("checked row").expect("request");
    assert_eq!(current.current["history_tip"], 0);
    assert_eq!(current.current["body"], "body/0");
    assert_eq!(current.body, body);
    let next_payload = Key::new(
        Table::Payloads,
        vec![Field::String(id), Field::String("body/1".to_owned())],
    )
    .expect("next payload key");
    assert_eq!(write.checked_row(&next_payload), Ok(None));
}

fn claim(id: &str, token: &str) -> ValidatedServiceCommand {
    ValidatedServiceCommand::parse(
        ServiceAction::GatewayClaim,
        &json!({"schema":1,"id":id,"claim":token}),
    )
    .expect("closed gateway claim")
}

fn completion(id: &str, token: &str, result: &Value) -> ValidatedServiceCommand {
    ValidatedServiceCommand::parse(
        ServiceAction::GatewayComplete,
        &json!({"schema":1,"id":id,"claim":token,"result":result}),
    )
    .expect("closed gateway completion")
}

fn withdrawal(id: &str) -> ValidatedServiceCommand {
    ValidatedServiceCommand::parse(ServiceAction::GatewayWithdraw, &json!({"schema":1,"id":id}))
        .expect("closed gateway withdrawal")
}

/// ´test:unit:gateway-claim-is-fresh-only-for-the-first-transition´
#[test]
fn gateway_claim_is_fresh_only_for_the_first_transition() {
    let before = pending();
    let command = claim(&before.id, "claim-one");
    let (claimed, first) = gateway::propose(&before, &command).expect("first claim");
    assert_eq!(claimed.service_claim.as_deref(), Some("claim-one"));
    assert!(first.newly_acquired);
    let (unchanged, again) = gateway::propose(&claimed, &command).expect("same claim");
    assert_eq!(unchanged, claimed);
    assert!(!again.newly_acquired);
}

/// ´test:unit:gateway-claim-refuses-another-identity´
#[test]
fn gateway_claim_refuses_another_identity() {
    let before = pending();
    let (claimed, _) =
        gateway::propose(&before, &claim(&before.id, "claim-one")).expect("first claim");
    let error = gateway::propose(&claimed, &claim(&before.id, "claim-two"))
        .expect_err("another claim must refuse");
    assert_eq!(error.class, "requests-service-claim");
}

/// ´test:unit:gateway-completion-requires-the-claimed-result´
#[test]
fn gateway_completion_requires_the_claimed_result() {
    let before = pending();
    let result = json!({"outcome":"complete","performed":true});
    let (claimed, _) =
        gateway::propose(&before, &claim(&before.id, "claim-one")).expect("first claim");
    let wrong = completion(&before.id, "claim-two", &result);
    assert_eq!(
        gateway::propose(&claimed, &wrong)
            .expect_err("another claim must refuse")
            .class,
        "requests-service-claim"
    );
    let right = completion(&before.id, "claim-one", &result);
    let (completed, _) = gateway::propose(&claimed, &right).expect("matching completion");
    assert_eq!(completed.state, State::Completed);
    assert_eq!(completed.service_result, Some(result));
    let (unchanged, _) = gateway::propose(&completed, &right).expect("matching retry");
    assert_eq!(unchanged, completed);
    let different = completion(&before.id, "claim-one", &json!({"outcome":"refused"}));
    assert_eq!(
        gateway::propose(&completed, &different)
            .expect_err("different result must refuse")
            .class,
        "requests-service-result"
    );
}

/// ´test:unit:gateway-waiter-departure-is-once-only´
#[test]
fn gateway_waiter_departure_is_once_only() {
    let before = pending();
    let command = withdrawal(&before.id);
    let (departed, _) = gateway::propose(&before, &command).expect("departure");
    assert!(departed.waiter_gone);
    let (unchanged, _) = gateway::propose(&departed, &command).expect("repeat departure");
    assert_eq!(unchanged, departed);
    let (claimed, answer) = gateway::propose(&departed, &claim(&before.id, "claim-one"))
        .expect("departed claim has a recorded refusal");
    assert!(!answer.newly_acquired);
    assert_eq!(claimed.state, State::Completed);
    assert_eq!(
        claimed
            .service_result
            .as_ref()
            .map(|value| &value["reason"]),
        Some(&json!("waiter-gone"))
    );
}

/// ´test:unit:gateway-stager-records-only-a-new-named-claim´
#[cfg(unix)]
#[test]
fn gateway_stager_records_only_a_new_named_claim() {
    let (_directory, root, id) = staged_fixture();
    let store = request_core::serial::open(&root).expect("checked store");
    let registry = kinds();
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let command = claim(&id, "claim-one");
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("claim mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    let operation = "2".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    let first = stage
        .stage_service(&GatewayService, &command, Some(&before))
        .expect("first claim staged");
    assert!(first.newly_acquired);
    assert!(stage.has_staged(&id));
    drop(stage);
    write.commit().expect("claim commit");

    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("replay mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    let operation = "3".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    let repeated = stage
        .stage_service(&GatewayService, &command, Some(&before))
        .expect("matching claim admitted without a new row");
    assert!(!repeated.newly_acquired);
    assert!(!stage.has_staged(&id));
}

/// ´test:unit:gateway-stager-commits-matching-completion´
#[cfg(unix)]
#[test]
fn gateway_stager_commits_matching_completion() {
    let (_directory, root, id) = staged_fixture();
    let store = request_core::serial::open(&root).expect("checked store");
    let registry = kinds();
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("claim mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    let operation = "4".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    assert!(
        stage
            .stage_service(&GatewayService, &claim(&id, "claim-one"), Some(&before))
            .expect("claim staged")
            .newly_acquired
    );
    assert!(stage.has_staged(&id));
    drop(stage);
    write.commit().expect("claim commit");

    let result = json!({"outcome":"complete","performed":true});
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("completion mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    let operation = "5".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(
            &GatewayService,
            &completion(&id, "claim-one", &result),
            Some(&before),
        )
        .expect("matching completion staged");
    assert!(stage.has_staged(&id));
    drop(stage);
    write.commit().expect("completion commit");

    let read = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("result read");
    let checked = read.request(&id).expect("checked row").expect("named row");
    let completed = checked_request(&checked).expect("validated completed request");
    assert_eq!(completed.state, State::Completed);
    assert_eq!(completed.service_claim.as_deref(), Some("claim-one"));
    assert_eq!(completed.service_result, Some(result));
}

/// ´test:unit:gateway-stager-commits-waiter-departure-once´
#[cfg(unix)]
#[test]
fn gateway_stager_commits_waiter_departure_once() {
    let (_directory, root, id) = staged_fixture();
    let store = request_core::serial::open(&root).expect("checked store");
    let registry = kinds();
    let domains = KindSchemas::new(&registry, &FixtureDomains);
    let command = withdrawal(&id);
    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("withdrawal mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    let operation = "6".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&GatewayService, &command, Some(&before))
        .expect("departure staged");
    assert!(stage.has_staged(&id));
    drop(stage);
    write.commit().expect("departure commit");

    let mut write = store
        .begin_mutation_until(
            &domains,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(10),
        )
        .expect("repeated withdrawal mutation");
    let before = write.request(&id).expect("checked row").expect("named row");
    assert!(
        checked_request(&before)
            .expect("validated request")
            .waiter_gone
    );
    let operation = "7".repeat(32);
    let mut stage = OwnerStage::new(&mut write, &operation);
    stage
        .stage_service(&GatewayService, &command, Some(&before))
        .expect("repeated departure admitted");
    assert!(!stage.has_staged(&id));
    drop(stage);
    write.commit().expect("unchanged retry commit");
}
