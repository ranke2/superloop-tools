//! Public resumed-launch acceptance with production mail custody.
#[cfg(unix)]
#[path = "support/resume_host_driver.rs"]
pub mod driver;
#[cfg(unix)]
#[path = "../../loop-home/tests/reply_custody.rs"]
pub mod fixture;
#[cfg(unix)]
#[path = "support/resume_host_fixture.rs"]
pub mod host;
#[cfg(unix)]
#[path = "support/resume_host_install.rs"]
pub mod install;
#[cfg(unix)]
#[path = "support/resume_host_refusals.rs"]
pub mod refusals;
#[cfg(unix)]
#[path = "support/resume_host_retained.rs"]
pub mod retained;
#[cfg(unix)]
#[path = "support/resume_host_scope.rs"]
pub mod scope;
#[cfg(unix)]
use std::io::Write as _;

#[cfg(unix)]
const PREVIEW: &str = "public_resumed_preview_uses_canonical_custody";

#[cfg(unix)]
fn public_resumed_preview_uses_canonical_custody() {
    let fixture = host::Host::new();
    let before = fixture.reservation();
    let inventory = fixture.inventory();
    let report = fixture
        .launch(true)
        .expect("authentic public helper preflight");
    assert_eq!(report["helper_preflight"]["state"], "passed", "{report}");
    assert_eq!(report["helper_preflight"]["helper_started"], false);
    assert_eq!(report["helper_preflight"]["credential_published"], false);
    assert_eq!(report["changed"], false);
    assert_eq!(
        fixture.helper_preflights(),
        1,
        "real private helper preflight executed"
    );
    assert_eq!(
        fixture.reservation(),
        before,
        "preview preserves raw reservation"
    );
    assert_eq!(fixture.inventory(), inventory, "preview publishes nothing");
}

#[cfg(unix)]
fn public_resumed_launch_uses_real_work_scope() {
    scope::run("success");
}

/// The public launch refusal names each in-window worker delivery.
#[cfg(unix)]
fn public_missing_reply_refusal_names_in_window_deliveries() {
    for case in [
        "reply-candidates-two",
        "reply-candidates-one",
        "reply-candidates-none",
    ] {
        scope::run(case);
    }
}

#[cfg(unix)]
fn public_resumed_inspector_refusal_restores_and_retries() {
    for history in ["reply", "failed"] {
        scope::run(&format!("inspector:{history}"));
    }
}

#[cfg(unix)]
fn public_resumed_helper_pin_refusal_restores_and_retries() {
    for history in ["reply", "failed"] {
        scope::run(&format!("helper-pin:{history}"));
    }
}

#[cfg(unix)]
fn public_resumed_stale_socket_refusal_restores_and_retries() {
    for history in ["reply", "failed"] {
        scope::run(&format!("stale-socket:{history}"));
    }
}

#[cfg(unix)]
fn public_resumed_credential_thread_start_refusal_restores_and_retries() {
    for history in ["reply", "failed"] {
        scope::run(&format!("credential:{history}"));
    }
}

#[cfg(unix)]
fn public_resumed_helper_readiness_refusal_restores_and_retries() {
    for history in ["reply", "failed"] {
        scope::run(&format!("readiness:{history}"));
    }
}

#[cfg(unix)]
fn public_resumed_rollback_retains_live_work_process() {
    scope::run("retained-live-process");
}

#[cfg(unix)]
fn public_resumed_rollback_retains_changed_request() {
    scope::run("retained-changed-request");
}

#[cfg(unix)]
fn public_resumed_rollback_retains_dispatch_intent() {
    scope::run("retained-intent");
}

#[cfg(unix)]
fn public_helper_stop_recovers_resumed_reply() {
    scope::complete_stop_race(true);
}
#[cfg(unix)]
fn public_helper_stop_recovers_resumed_no_reply() {
    scope::complete_stop_race(false);
}

#[cfg(unix)]
fn public_failed_round_inspection_uses_allocated_worker() {
    let fixture = host::Host::new();
    refusals::failed_history(&fixture);
    let (base, _) =
        superloop_lane::load_plan(fixture.home(), "alpha", "R", (0, 0)).expect("base plan");
    let record: serde_json::Value = serde_json::from_slice(&fixture.reservation()).expect("record");
    assert_eq!(base.document["worker_uid"], 64009);
    assert_eq!(record["worker_uid"], 64010);
    let session = r"
import json,os,sys
from pathlib import Path
home=Path(sys.argv[1]);record=json.loads((home/'runs/.reservation-R.json').read_text())
root=Path(record['plan']['home'])/'.codex/sessions'
root.mkdir(parents=True,exist_ok=True)
leaf=root/'rollout-fixture-fixture-thread.jsonl';leaf.write_bytes(b'synthetic session existence only')
for p in [root,leaf]:os.chown(p,64010,64010)
";
    host::mapped(fixture.home(), session);
    let before = fixture.reservation();
    let error = fixture
        .launch(true)
        .expect_err("failed round requires explicit choice");
    assert_eq!(
        error.kind, "round-choice",
        "allocated session owner accepted: {error}"
    );
    let preview: serde_json::Value = serde_json::from_str(
        error
            .detail
            .split_once("; preview=")
            .expect("choice evidence")
            .1,
    )
    .expect("preview");
    assert_eq!(preview["thread_files"]["present"], true);
    let chosen = fixture
        .launch_choice(true, true)
        .expect("allocated worker resume preview");
    assert_eq!(chosen["helper_preflight"]["state"], "passed");
    assert_eq!(
        fixture.reservation(),
        before,
        "inspection publishes nothing"
    );
    host::mapped(
        fixture.home(),
        &session.replace("os.chown(p,64010,64010)", "os.chown(p,64009,64009)"),
    );
    let error = fixture
        .launch(true)
        .expect_err("foreign session owner refuses");
    assert_eq!(error.kind, "inspect-round");
    assert!(
        error
            .detail
            .contains("session directory owner differs from worker"),
        "{error}"
    );
    assert_eq!(
        fixture.reservation(),
        before,
        "foreign owner refusal publishes nothing"
    );
}

#[cfg(unix)]
fn public_late_reply_binds_and_settles_after_readback_refusal() {
    scope::late_reply("success");
}

#[cfg(unix)]
fn public_late_reply_settles_after_failed_driver() {
    scope::late_reply("failed");
}

#[cfg(unix)]
fn public_over_budget_round_settles_with_delivered_reply() {
    scope::late_reply("over-budget");
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|s| s == "--fixture-scope") {
        return scope::child(&args[1..]);
    }
    if args.first().is_some_and(|s| s == "--fixture-driver") {
        return driver::child(&args[1..]);
    }
    if std::env::var_os("LOOP_HOME_REPLY_PHASE").is_some()
        || args.first().is_some_and(|a| a.starts_with("_mail-worker-"))
    {
        return fixture::main();
    }
    let selection = fixture::TestArguments::parse(&std::env::args_os().skip(1).collect::<Vec<_>>())
        .expect("supported test selection");
    let tests = cases();
    let mut passed = 0;
    let mut failed = 0;
    for (name, test) in tests {
        if !selection.selected_for(name) {
            continue;
        }
        let began = std::time::Instant::now();
        if selection.list {
            writeln!(std::io::stdout().lock(), "{name}: test").expect("list");
        } else if std::panic::catch_unwind(test).is_ok() {
            passed += 1;
            writeln!(std::io::stdout().lock(), "test {name} ... ok").expect("result");
        } else {
            failed += 1;
            writeln!(std::io::stdout().lock(), "test {name} ... FAILED").expect("result");
        }
        if !selection.list {
            writeln!(
                std::io::stdout().lock(),
                "CASE-WALL {name} wall_seconds={:.3}",
                began.elapsed().as_secs_f64()
            )
            .expect("case timing");
        }
    }
    if !selection.list {
        writeln!(
            std::io::stdout().lock(),
            "test result: {}. {passed} passed; {failed} failed; 0 ignored; {} filtered out",
            if failed == 0 { "ok" } else { "FAILED" },
            17 - passed - failed
        )
        .expect("summary");
    }
    if failed == 0 {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(unix)]
fn cases() -> [(&'static str, fn()); 17] {
    [
        (
            "public_over_budget_round_settles_with_delivered_reply",
            public_over_budget_round_settles_with_delivered_reply,
        ),
        (
            "public_late_reply_settles_after_failed_driver",
            public_late_reply_settles_after_failed_driver,
        ),
        (
            "public_late_reply_binds_and_settles_after_readback_refusal",
            public_late_reply_binds_and_settles_after_readback_refusal,
        ),
        (
            "public_failed_round_inspection_uses_allocated_worker",
            public_failed_round_inspection_uses_allocated_worker,
        ),
        (
            "public_helper_stop_recovers_resumed_reply",
            public_helper_stop_recovers_resumed_reply,
        ),
        (
            "public_helper_stop_recovers_resumed_no_reply",
            public_helper_stop_recovers_resumed_no_reply,
        ),
        (
            "public_resumed_inspector_refusal_restores_and_retries",
            public_resumed_inspector_refusal_restores_and_retries,
        ),
        (
            "public_resumed_helper_pin_refusal_restores_and_retries",
            public_resumed_helper_pin_refusal_restores_and_retries,
        ),
        (
            "public_resumed_stale_socket_refusal_restores_and_retries",
            public_resumed_stale_socket_refusal_restores_and_retries,
        ),
        (
            "public_resumed_credential_thread_start_refusal_restores_and_retries",
            public_resumed_credential_thread_start_refusal_restores_and_retries,
        ),
        (
            "public_resumed_helper_readiness_refusal_restores_and_retries",
            public_resumed_helper_readiness_refusal_restores_and_retries,
        ),
        (
            "public_resumed_rollback_retains_live_work_process",
            public_resumed_rollback_retains_live_work_process,
        ),
        (
            "public_resumed_rollback_retains_changed_request",
            public_resumed_rollback_retains_changed_request,
        ),
        (
            "public_resumed_rollback_retains_dispatch_intent",
            public_resumed_rollback_retains_dispatch_intent,
        ),
        (PREVIEW, public_resumed_preview_uses_canonical_custody),
        (
            "public_resumed_launch_uses_real_work_scope",
            public_resumed_launch_uses_real_work_scope,
        ),
        (
            "public_missing_reply_refusal_names_in_window_deliveries",
            public_missing_reply_refusal_names_in_window_deliveries,
        ),
    ]
}

#[cfg(windows)]
#[path = "support/windows_refusal.rs"]
mod windows_refusal;

/// The cases need a Linux user namespace. Windows checks instead that the private
/// inspector of a round refuses by name, and that a continuation without a configured loop
/// names the missing folder. The refusal of a configured one for lack of a mail store has
/// its own unit test, `windows_resume_is_refused_without_a_mail_store`.
#[cfg(windows)]
fn main() {
    use std::io::Write as _;

    let lane = env!("CARGO_BIN_EXE_superloop-lane");
    windows_refusal::assert_refused(
        lane,
        &["_inspect-round"],
        "_inspect-round",
        "a Linux user namespace",
        true,
    );
    windows_refusal::assert_refusal(
        lane,
        &["launch", "alpha", "r", "--round", "work"],
        true,
        |profile| {
            format!(
                "protected-path: {}: no object has this name",
                profile.join(".config").display()
            )
        },
    );
    std::io::stdout()
        .write_all(b"resumed launch: refusals checked, 0 custody cases run\n")
        .expect("fixture result");
}
