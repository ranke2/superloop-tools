//! What stays closed behind an authenticated identity on Windows. The tests supply
//! the identity themselves; they are no evidence that one can be established.

use super::*;
use execute_command::snapshot::{PolicySnapshot, Source};
use std::fs;

struct Fixture {
    root: tempfile::TempDir,
    authority: Authority,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("journal root");
        let authority = Authority {
            schema: 1,
            loop_name: "fixture".into(),
            root: root.path().into(),
            principal: "fixture-loop".into(),
            registration: "registered-fixture".into(),
            snapshot_digest: "fixture-digest".into(),
            role: "orchestrator".into(),
            cwd: "fixture-directory".into(),
            scope: Some("estate".into()),
        };
        Self { root, authority }
    }

    fn call(&self, action: &str, input: &Value, agent: &Value) -> Result<Value, Error> {
        validate_input(action, input)?;
        let request = (action == "judge").then(|| decoded(&input["request"]));
        let directory = Directory::open(self.root.path()).map_err(Error::storage)?;
        execute(
            action,
            input,
            request,
            &self.authority,
            &policy_with(agent),
            &directory,
        )
    }

    fn assert_empty(&self) {
        assert_eq!(fs::read_dir(self.root.path()).expect("journal").count(), 0);
    }
}

fn policy_with(agent: &Value) -> PolicySnapshot {
    let source = |value| Source::new("fixture".into(), value).expect("source");
    PolicySnapshot {
        schema: 1,
        loop_name: "fixture".into(),
        loop_uid: 41001,
        written_at: "1".into(),
        door: true,
        registry: source(json!({"floor":"audit"})),
        modes: source(json!({"ledger":{"loop_settings":[],"classes":[]},"effective":{}})),
        learned: source(json!({"groups":{}})),
        rubric: source(json!({"agent":agent})),
    }
}

fn request() -> Value {
    let mut request = json!({"schema":1,"command":{"representation":"bytes","bytes":b"printf fixture"},"context":{
        "cwd":"fixture-directory","requester":"fixture-loop","loop_id":"fixture","lane":null,"run":null,"purpose":"fixture command",
        "deadline_unix_ms":4_102_444_800_000_u64,"snapshot":"fixture","registration":"registered-fixture","resources":[],"authority":"caller-loop",
        "checks":[],"rubric":"no direct vendor configured","mode":"enforce","floor":"enforce","policy":"review required after deterministic miss"},
        "implications":{"effects":[],"resources":[],"principals":[],"reversibility":"unknown","scope_uncertainty":"fixture observation","evidence":[]}});
    request["binding"] = json!({"request_id":request_core::request_id(request.to_string().as_bytes()),"context_digest":request_core::request_id(request["context"].to_string().as_bytes())});
    request
}

fn decoded(request: &Value) -> Request {
    let request =
        Request::from_json(&serde_json::to_vec(request).expect("request JSON")).expect("request");
    assert!(binding_valid(&request));
    request
}

/// ´claim:command:windows-status-without-a-binding-names-the-context-and-writes-nothing´
/// ´test:unit:windows-status-names-the-context-without-a-journal´
#[test]
fn windows_status_names_the_context_without_a_journal() {
    let fixture = Fixture::new();
    let answer = fixture
        .call(
            "status",
            &json!({"schema":1,"binding":null,"resolve":null}),
            &Value::Null,
        )
        .expect("context");
    assert_eq!(answer["context"]["principal"], "fixture-loop");
    fixture.assert_empty();
}

/// The journal keeps the refusal's own class and leaves not even a lock file.
/// ´claim:command:windows-journal-refuses-undeclared-durability-before-any-file´
/// ´test:unit:windows-journal-refuses-undeclared-durability-before-any-file´
#[test]
fn windows_journal_refuses_undeclared_durability_before_any_file() {
    let fixture = Fixture::new();
    let request = request();
    let binding = &request["binding"];
    for (action, input) in [
        ("judge", json!({"schema":1,"request":request})),
        (
            "answer",
            json!({"schema":1,"answer":{"binding":binding,"review":"review","answer":"approve","adjudicator":"fixture-loop","reason":"reviewed"}}),
        ),
        ("claim", json!({"schema":1,"binding":binding})),
        (
            "complete",
            json!({"schema":1,"binding":binding,"outcome":null}),
        ),
        (
            "status",
            json!({"schema":1,"binding":binding,"resolve":null}),
        ),
    ] {
        let error = fixture
            .call(action, &input, &Value::Null)
            .expect_err("closed journal");
        assert_eq!(error.rule, "durability-undeclared", "{action}: {error:?}");
        fixture.assert_empty();
    }
}

/// A configured agent is refused instead of judged; without one the request is
/// referred, as on every host.
/// ´claim:command:windows-configured-door-agent-refuses-and-an-incomplete-one-refers´
/// ´test:unit:windows-configured-door-agent-refuses-without-a-verdict´
#[test]
fn windows_configured_door_agent_refuses_without_a_verdict() {
    let request = decoded(&request());
    let agent = json!({"executable":r"C:\fixture\agent.exe","model":"fixture"});
    let error = judgement::judge(&policy_with(&agent), &request).expect_err("no door agent");
    assert_eq!(error.rule, "host-unsupported");
    assert_eq!(error.detail, "command requires door-agent");
    for incomplete in [
        Value::Null,
        json!({"executable":r"C:\fixture\agent.exe","model":" "}),
        json!({"executable":"agent.exe","model":"fixture"}),
    ] {
        let verdict = judgement::judge(&policy_with(&incomplete), &request).expect("referral");
        assert_eq!(verdict.judgement, Judgement::Refer);
        assert_eq!(verdict.reason.as_str(), "door-agent-unconfigured");
    }
}
