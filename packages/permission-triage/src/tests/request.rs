//! Request decoding tests, which need no host facility and run on every host.

use serde_json::{Value, json};

use crate::{DecodeResult, decode_request};

pub fn input(tool: &str, tool_input: Value) -> Value {
    let mut value = json!({
        "session_id": "session-example",
        "cwd": "/project",
        "permission_mode": "manual",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_use_id": "use-example"
    });
    value["tool_input"] = tool_input;
    value
}

pub fn decode(value: &Value) -> DecodeResult {
    decode_request(&serde_json::to_vec(value).expect("fixture JSON serializes"))
}

/// ´test:crate:complete-hook-request-decodes-and-exposes-typed-fields´
#[test]
fn complete_hook_request_decodes_and_exposes_typed_fields() {
    let mut value = input(
        "Bash",
        json!({
            "command": "pwd",
            "description": "observe the project",
            "timeout": 3000,
            "run_in_background": false,
            "future_bash_field": [1, 2, 3]
        }),
    );
    value["future_hook_field"] = json!({ "ignored": true });
    let DecodeResult::Decoded(request) = decode(&value) else {
        panic!("complete fixture must decode");
    };
    assert_eq!(request.session_id(), "session-example");
    assert_eq!(request.cwd(), "/project");
    assert_eq!(request.permission_mode(), "manual");
    assert_eq!(request.hook_event_name(), "PreToolUse");
    assert_eq!(request.tool_name(), "Bash");
    assert_eq!(request.tool_use_id(), "use-example");
    let bash = request.bash().expect("Bash adapter is present");
    assert_eq!(bash.command(), "pwd");
    assert_eq!(bash.description(), Some("observe the project"));
    assert_eq!(bash.timeout_ms(), Some(3000));
    assert_eq!(bash.run_in_background(), Some(false));
}

/// ´test:crate:optional-role-signal-fields-decode-without-tightening-input´
#[test]
fn optional_role_signal_fields_decode_without_tightening_input() {
    let absent = decode(&input("Read", json!({ "file_path": "README.md" })));
    let absent_debug = format!("{absent:?}");
    assert!(
        absent_debug.contains("transcript_path: None"),
        "absent optional role signals must remain absent after decoding"
    );
    assert!(absent_debug.contains("agent_id: None"));

    let mut present = input("Read", json!({ "file_path": "README.md" }));
    present["transcript_path"] = json!("/run/subagents/agent.jsonl");
    present["agent_id"] = json!("agent-7");
    present["future_hook_field"] = json!({ "still": "ignored" });
    let present_debug = format!("{:?}", decode(&present));
    assert!(present_debug.contains("/run/subagents/agent.jsonl"));
    assert!(present_debug.contains("agent-7"));

    for (field, value) in [
        ("transcript_path", json!(7)),
        ("agent_id", json!(["agent"])),
    ] {
        let mut wrong = input("Read", json!({ "file_path": "README.md" }));
        wrong[field] = value;
        assert!(matches!(decode(&wrong), DecodeResult::Decoded(_)));
    }
}

/// ´test:crate:malformed-json-and-non-object-are-unclassifiable´
#[test]
fn malformed_json_and_non_object_are_unclassifiable() {
    for bytes in [b"{".as_slice(), b"[]".as_slice()] {
        assert!(matches!(
            decode_request(bytes),
            DecodeResult::Unclassifiable { .. }
        ));
    }
}

/// ´test:crate:missing-and-wrong-typed-hook-fields-are-unclassifiable´
#[test]
fn missing_and_wrong_typed_hook_fields_are_unclassifiable() {
    let fields = [
        "session_id",
        "cwd",
        "permission_mode",
        "hook_event_name",
        "tool_name",
        "tool_input",
        "tool_use_id",
    ];
    for field in fields {
        let mut missing = input("Read", json!({ "file_path": "README.md" }));
        missing
            .as_object_mut()
            .expect("object fixture")
            .remove(field);
        assert!(matches!(
            decode(&missing),
            DecodeResult::Unclassifiable { .. }
        ));

        let mut wrong = input("Read", json!({ "file_path": "README.md" }));
        wrong[field] = Value::Bool(false);
        assert!(matches!(
            decode(&wrong),
            DecodeResult::Unclassifiable { .. }
        ));
    }
}

/// ´test:crate:wrong-event-and-bash-field-types-are-unclassifiable´
#[test]
fn wrong_event_and_bash_field_types_are_unclassifiable() {
    let mut wrong_event = input("Read", json!({ "file_path": "README.md" }));
    wrong_event["hook_event_name"] = json!("PostToolUse");
    assert!(matches!(
        decode(&wrong_event),
        DecodeResult::Unclassifiable { .. }
    ));

    let fixtures = [
        json!({}),
        json!({ "command": 7 }),
        json!({ "command": "pwd", "description": false }),
        json!({ "command": "pwd", "run_in_background": "yes" }),
        json!({ "command": "pwd", "timeout": -1 }),
        json!({ "command": "pwd", "timeout": 1.5 }),
        json!({ "command": "pwd", "timeout": 600_001 }),
    ];
    for fixture in fixtures {
        assert!(matches!(
            decode(&input("Bash", fixture)),
            DecodeResult::Unclassifiable { .. }
        ));
    }
}

/// ´test:crate:timeout-number-string-and-absence-have-distinct-results´
#[test]
fn timeout_number_string_and_absence_have_distinct_results() {
    assert!(matches!(
        decode(&input("Bash", json!({ "command": "pwd", "timeout": 1 }))),
        DecodeResult::Decoded(_)
    ));
    assert!(matches!(
        decode(&input("Bash", json!({ "command": "pwd", "timeout": "1" }))),
        DecodeResult::Unclassifiable { .. }
    ));
    let DecodeResult::Decoded(request) = decode(&input("Bash", json!({ "command": "pwd" }))) else {
        panic!("absent optional timeout must decode");
    };
    assert_eq!(request.bash().expect("Bash input").timeout_ms(), None);
}
