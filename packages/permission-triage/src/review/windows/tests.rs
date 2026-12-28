//! Windows outbox review tests. A junction carries the proof that a link is refused.

use std::ffi::OsStr;

use serde_json::json;
use superloop_cli_common::platform::access::create_dir_with;
use superloop_cli_common::platform::dir::Dir;

use super::super::{MAX_JOURNAL_RECORD_BYTES, ReviewError, load_outbox_review};
use crate::journal::outbox_event_rule;
use crate::role::{Fixture, junction, make_file, readable};

/// One estate escalation, as a worker of loop `alpha` deposits it.
fn event(id: &str) -> Vec<u8> {
    let mut line = serde_json::to_vec(&json!({
        "schema": 2,
        "event": "escalated",
        "event_id": id,
        "recorded_at": "2026-09-03T00:00:00.000000000Z",
        "tool_use_id": "use-fixed",
        "request_digest": "request-fixed",
        "tool": "Bash",
        "cwd": "C:\\work\\alpha",
        "command": "printf fixed",
        "classification": "suspicious",
        "reason": "fixture reason",
        "scope": "estate",
        "mode": "enforce",
        "would_be_decision": "deny",
        "emitted_decision": "deny",
        "role": "orchestrator-subagent",
        "loop_name": "alpha",
        "stale_session": false,
        "general_rubric_digest": "general-fixed",
        "owner_rubric_digest": null,
        "domain_rubric_digest": null,
        "model_status": "success",
        "wall_ms": 0,
        "model_wall_ms": 0,
    }))
    .expect("record");
    line.push(b'\n');
    line
}

/// ´test:unit:windows-outbox-review-names-every-unsafe-event-file´
#[test]
fn windows_outbox_review_names_every_unsafe_event_file() {
    let fixture = Fixture::new("outbox-review");
    let outbox = fixture.path().join("alpha");
    let held = Dir::open_root(fixture.path()).expect("held fixture");
    let rule = outbox_event_rule().expect("rule");
    create_dir_with(&held, OsStr::new("alpha"), &rule).expect("outbox");

    let id = |digit: &str| digit.repeat(64);
    make_file(&outbox, &id("1"), &rule, &event(&id("1")));
    // Only the rule differs from the accepted event.
    make_file(&outbox, &id("2"), &readable(), &event(&id("2")));
    // Only the padding, which JSON ignores, differs from an accepted event.
    let mut large = vec![b' '; MAX_JOURNAL_RECORD_BYTES];
    large.extend(event(&id("3")));
    make_file(&outbox, &id("3"), &rule, &large);
    junction(&outbox.join(id("4")), fixture.path());
    make_file(&outbox, &id("5"), &rule, &event(&id("6")));

    let absent = fixture.path().join("beta");
    let review = load_outbox_review(&[
        ("alpha".to_owned(), outbox.clone()),
        ("beta".to_owned(), absent.clone()),
    ])
    .expect("review");
    let [accepted] = review.events.as_slice() else {
        panic!("one accepted event expected: {review:?}");
    };
    assert_eq!(accepted.path, outbox.join(id("1")));
    assert!(!accepted.loop_mismatch);
    assert_eq!(
        review.malformed_files,
        ["2", "3", "4", "5"].map(|digit| outbox.join(id(digit)))
    );
    assert_eq!(review.absent_directories, [("beta".to_owned(), absent)]);
}

/// ´test:unit:windows-outbox-review-refuses-a-linked-outbox´
#[test]
fn windows_outbox_review_refuses_a_linked_outbox() {
    let fixture = Fixture::new("outbox-review-link");
    let target = fixture.path().join("target");
    std::fs::create_dir(&target).expect("target");
    let link = fixture.path().join("alpha");
    junction(&link, &target);
    assert!(matches!(
        load_outbox_review(&[("alpha".to_owned(), link)]),
        Err(ReviewError::OutboxUnavailable { .. })
    ));
}
