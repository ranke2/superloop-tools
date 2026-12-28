//! Gate decisions on a Windows host, from registration to a published result.
//!
//! The Unix fixtures of these decisions need a shell and special files. Mirrors are local bare
//! repositories. No fixture has a request journal, so no proposal is filed here.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_registration_names_its_refusal_and_is_stored_once`] |  | — |
//! | [`windows_refused_requests_name_their_rule_and_keep_the_watermark`] |  | — |
//! | [`windows_sequences_only_rise`] |  | — |
//! | [`windows_run_budget_and_cooldown_stop_before_the_runner`] |  | — |
//! | [`windows_long_output_is_published_in_ordered_chunks`] |  | — |
//! | [`windows_snapshot_reaches_the_mirror_without_linked_content`] |  | — |
//! | [`windows_failed_push_withdraws_the_older_snapshot`] |  | — |
//! | [`windows_registration_rules_and_defaults_hold`] |  | — |
//! | [`windows_each_operation_is_accepted_in_sequence`] |  | — |
//! | [`windows_status_names_stray_files_and_changes_no_record`] |  | — |
//! | [`windows_empty_files_below_a_hidden_top_name_are_omitted`] |  | — |
//! | [`windows_registered_packages_are_resolved_in_the_snapshot`] |  | — |
//! | [`windows_runner_outcomes_become_typed_results`] |  | — |
//! | [`windows_published_results_keep_their_exact_text`] |  | — |
//! | [`windows_blocked_output_file_is_named_by_its_class`] |  | — |
//! | [`windows_defective_current_result_is_replaced_and_audited`] |  | — |
//! | [`windows_audit_records_of_another_shape_stop_the_reader`] |  | — |
//! | [`windows_stored_verdict_of_another_shape_is_refused`] |  | — |
//! | [`windows_busy_lane_names_the_lock_and_its_holder`] |  | — |
//! | [`windows_heartbeat_is_stale_after_two_intervals`] |  | — |
//! | [`windows_zero_approval_margin_is_refused_everywhere`] |  | — |
//! | [`windows_supervised_failures_leave_a_crash_report`] |  | — |
//! | [`windows_supervision_role`] |  | — |

use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use superloop_cli_common::platform::process::system_directory;
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, Wait, spawn};

use super::{junction, registration_source};
use crate::gateway::{Gateway, GatewayError};
use crate::serve::{
    ServeConfig, heartbeat_liveness, supervise_serve, write_proposal_result, write_result,
};
use crate::types::{
    ActionLockReapReason, AuditActor, AuditEvent, BudgetPolicy, Operation, OperationResult,
    OutputChunk, OutputStream, ProposalExpiryReason, ProposalVerdict, RefusalCap, RefusalRule,
    Registration, RegistrationChange, RegistrationRule, RequestValidationResult,
    ResultProjectionReplacementReason, ResultVerdict, ServeCrashReport, ServeDeathReason,
    ServeFailureKind, ServeHeartbeat, ServeLiveness, ServeProcessState, ServeStopReason,
    ValidationOutcome, VerdictDecision, WorkerPathClass, WorkerPathDefect,
};

const LANE: &str = "lane-a";
const PUSH: &str = r#"{"schema":1,"seq":1,"op":"push"}"#;
/// Names the state root for the child of the supervision test.
const STATE_ENV: &str = "LANE_GATEWAY_WINDOWS_TEST_GATE_STATE";
const MARGIN_ENV: &str = "LANE_GATEWAY_APPROVE_MARGIN_SECONDS";
/// Ends a hung child and measures nothing.
const PATIENCE: Duration = Duration::from_secs(300);

/// A worktree, an empty bare mirror and a state root that does not exist.
struct Fixture {
    root: PathBuf,
    gateway: Gateway,
    registration: Registration,
}

impl Fixture {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "lane-gateway-windows-gate-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let worktree = root.join("worktree");
        fs::create_dir_all(&worktree).expect("worktree");
        git(&root, &["init", "--bare", "--quiet", "mirror.git"]);
        let mut registration =
            Registration::from_toml(&registration_source(LANE, &worktree)).expect("registration");
        registration.mirror_remote = text(&root.join("mirror.git"));
        Self {
            gateway: Gateway::new(root.join("state")),
            root,
            registration,
        }
    }

    fn registered() -> Self {
        let fixture = Self::new();
        fixture.register(&fixture.registration);
        fixture
    }

    /// A registered worktree with one committed package.
    fn with_commit() -> Self {
        let mut fixture = Self::new();
        let worktree = &fixture.registration.worktree;
        git(worktree, &["init", "--quiet"]);
        let package = worktree.join("packages").join("part");
        fs::create_dir_all(&package).expect("package");
        fs::write(package.join("Cargo.toml"), "[package]\nname = \"part\"\n").expect("manifest");
        fs::write(package.join("tracked.txt"), "base\n").expect("tracked file");
        git(worktree, &["add", "--all"]);
        git(
            worktree,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@localhost",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                "base",
            ],
        );
        fixture.registration.base_commit = git(worktree, &["rev-parse", "HEAD"]);
        fixture.register(&fixture.registration);
        fixture
    }

    fn register(&self, registration: &Registration) {
        self.gateway
            .register(registration)
            .expect("accepted registration");
    }

    /// Register a lane and record a successful push for it, so that a run is admitted.
    fn register_with_snapshot(&self, lane: &str, budgets: BudgetPolicy) {
        let mut registration = self.registration.clone();
        lane.clone_into(&mut registration.lane);
        registration.budgets = budgets;
        self.register(&registration);
        let pushed = OperationResult::success(
            1,
            Operation::Push,
            1,
            Some("a".repeat(40)),
            String::new(),
            String::new(),
        );
        let result = Box::new(pushed);
        self.gateway
            .append_audit(lane, AuditEvent::Result { result })
            .expect("recorded push");
    }

    fn process(&self, lane: &str, source: &str, config: &ServeConfig) -> OperationResult {
        self.gateway
            .process_request(lane, source, config)
            .expect("typed result")
    }

    fn run(&self, lane: &str, seq: u64, config: &ServeConfig) -> OperationResult {
        let source = format!(r#"{{"schema":1,"seq":{seq},"op":"run","command":"clippy"}}"#);
        self.process(lane, &source, config)
    }

    fn push(&self, seq: u64) -> OperationResult {
        let source = PUSH.replace("\"seq\":1", &format!("\"seq\":{seq}"));
        self.process(LANE, &source, &ServeConfig::for_gateway(&self.gateway))
    }

    /// A runner that is the command interpreter with `line`. Its last command must be a
    /// comment, which takes in the operands that the gateway appends.
    fn config(&self, line: &str) -> ServeConfig {
        let system = system_directory().expect("system folder");
        let mut prefix = vec![
            text(&system.join("cmd.exe")),
            "/d".to_owned(),
            "/c".to_owned(),
        ];
        prefix.extend(line.split(' ').map(str::to_owned));
        ServeConfig::for_gateway(&self.gateway).with_runner_prefix(prefix)
    }

    fn events(&self, lane: &str) -> Vec<AuditEvent> {
        let records = self.gateway.audit_records(lane).expect("audit");
        records.into_iter().map(|record| record.event).collect()
    }

    fn mirror_git(&self, arguments: &[&str]) -> String {
        git(&self.root.join("mirror.git"), arguments)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn text(path: &Path) -> String {
    path.to_str().expect("text path").to_owned()
}

fn git(directory: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("LC_ALL", "C")
        .output()
        .expect("git starts");
    assert!(output.status.success(), "{arguments:?}: {output:?}");
    String::from_utf8(output.stdout)
        .expect("text output")
        .trim()
        .to_owned()
}

fn refused_rule(result: &RequestValidationResult) -> Option<RefusalRule> {
    match &result.outcome {
        ValidationOutcome::Refused { refusal } => Some(refusal.rule),
        ValidationOutcome::Accepted { .. } => None,
    }
}

/// A path without its drive or its root is relative. A mirror is reached by its host path and
/// by a file URL, and an absent one is refused in both forms. A refusal leaves no state root.
///
/// ´test:unit:windows-registration-names-its-refusal-and-is-stored-once´
#[test]
fn windows_registration_names_its_refusal_and_is_stored_once() {
    let fixture = Fixture::new();
    let path = fixture.registration.mirror_remote.clone();
    let url = format!("file:///{}", path.replace('\\', "/"));
    let refusal = |registration: &Registration| match fixture.gateway.register(registration) {
        Err(GatewayError::Registration(refusal)) => refusal.rule,
        outcome => panic!("{outcome:?}"),
    };

    for (worktree, rule) in [
        ("worktree", RegistrationRule::WorktreeMustBeAbsolute),
        (r"\worktree", RegistrationRule::WorktreeMustBeAbsolute),
        ("C:worktree", RegistrationRule::WorktreeMustBeAbsolute),
        (&text(&fixture.root), RegistrationRule::StateInsideWorktree),
    ] {
        let mut registration = fixture.registration.clone();
        registration.worktree = worktree.into();
        assert_eq!(refusal(&registration), rule, "{worktree}");
    }
    for remote in [&path, &url] {
        let mut registration = fixture.registration.clone();
        registration.mirror_remote = format!("{remote}-absent");
        assert_eq!(
            refusal(&registration),
            RegistrationRule::MirrorRemoteUnreachable,
            "{remote}"
        );
    }
    assert!(!fixture.gateway.state_dir().exists());

    for (lane, remote) in [("lane-path", path), ("lane-url", url)] {
        let mut registration = fixture.registration.clone();
        lane.clone_into(&mut registration.lane);
        registration.mirror_remote = remote;
        fixture.register(&registration);
        assert_eq!(refusal(&registration), RegistrationRule::DuplicateLane);
        assert_eq!(
            fixture.gateway.load_registration(lane).expect("stored"),
            registration
        );
    }
    assert_eq!(fixture.gateway.registrations().expect("stored").len(), 2);
}

/// An inspection gives the same answer as the validation and leaves no record.
///
/// ´test:unit:windows-refused-requests-name-their-rule-and-keep-the-watermark´
#[test]
fn windows_refused_requests_name_their_rule_and_keep_the_watermark() {
    let fixture = Fixture::registered();
    let gateway = &fixture.gateway;
    for (lane, request, rule) in [
        ("lane-b", PUSH, RefusalRule::UnregisteredLane),
        (LANE, "{not-json", RefusalRule::MalformedJson),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"push","surprise":true}"#,
            RefusalRule::UnknownRequestField,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"push","command":null}"#,
            RefusalRule::MalformedRequest,
        ),
        (
            LANE,
            r#"{"schema":2,"seq":1,"op":"push"}"#,
            RefusalRule::UnsupportedRequestSchema,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"run","command":"shell"}"#,
            RefusalRule::UnknownRosterCommand,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"run","command":"clippy","argv":["cargo"]}"#,
            RefusalRule::RunArgvForbidden,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"propose","argv":["cargo"]}"#,
            RefusalRule::ProposeReasonRequired,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"withdraw"}"#,
            RefusalRule::WithdrawShapeInvalid,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"withdraw","proposal_lane":"lane-a","proposal_seq":1,"argv":["cargo"]}"#,
            RefusalRule::WithdrawShapeInvalid,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"push","proposal_lane":"lane-a","proposal_seq":1}"#,
            RefusalRule::WithdrawShapeInvalid,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"withdraw","proposal_lane":"lane-b","proposal_seq":1}"#,
            RefusalRule::WithdrawNotOwner,
        ),
        (
            LANE,
            r#"{"schema":1,"seq":1,"op":"run","command":"clippy"}"#,
            RefusalRule::NoSnapshot,
        ),
    ] {
        let before = fixture.events(lane).len();
        let checked = gateway.check_request(lane, request).expect("inspection");
        assert_eq!(refused_rule(&checked), Some(rule), "{request}");
        assert_eq!(fixture.events(lane).len(), before);

        let validated = gateway.validate_request(lane, request).expect("validation");
        assert_eq!(refused_rule(&validated), Some(rule), "{request}");
        let events = fixture.events(lane);
        assert!(
            matches!(
                &events[before..],
                [AuditEvent::Request { .. }, AuditEvent::Refusal { refusal }]
                    if refusal.rule == rule
                        && refusal.field.as_deref()
                            == (rule == RefusalRule::UnknownRequestField).then_some("surprise")
            ),
            "{events:?}"
        );
        assert_eq!(gateway.request_watermark(lane).expect("watermark"), None);
    }
    let accepted = gateway.validate_request(LANE, PUSH).expect("validation");
    assert_eq!(refused_rule(&accepted), None);
    assert_eq!(gateway.request_watermark(LANE).expect("watermark"), Some(1));
}

/// Every accepted sequence replaces the watermark file, which a second gateway then reads.
///
/// ´test:unit:windows-sequences-only-rise´
#[test]
fn windows_sequences_only_rise() {
    let fixture = Fixture::registered();
    for (seq, rule, watermark) in [
        (7, None, 7),
        (7, Some(RefusalRule::SequenceReplay), 7),
        (6, Some(RefusalRule::SequenceRegression), 7),
        (8, None, 8),
    ] {
        let gateway = Gateway::new(fixture.gateway.state_dir());
        let request = format!(r#"{{"schema":1,"seq":{seq},"op":"push"}}"#);
        let result = gateway
            .validate_request(LANE, &request)
            .expect("validation");
        assert_eq!(refused_rule(&result), rule, "{seq}");
        let status = gateway.status().expect("status");
        assert_eq!(status.lanes[0].seq_watermark, Some(watermark), "{seq}");
    }
    let watermarks = fixture.gateway.state_dir().join("watermarks");
    assert_eq!(fs::read_dir(watermarks).expect("listing").count(), 1);
}

/// The runner writes one word, so its absence shows that a refused run started nothing.
///
/// ´test:unit:windows-run-budget-and-cooldown-stop-before-the-runner´
#[test]
fn windows_run_budget_and_cooldown_stop_before_the_runner() {
    let fixture = Fixture::new();
    let config = fixture.config("echo ran&rem");
    let budgets = |run_cap, cooldown_seconds| BudgetPolicy {
        run_cap,
        cooldown_seconds,
    };
    fixture.register_with_snapshot("lane-capped", budgets(2, 0));
    fixture.register_with_snapshot("lane-cooling", budgets(2, 3_600));

    let mut consumed = 0;
    for seq in [2, 3] {
        let result = fixture.run("lane-capped", seq, &config);
        assert_eq!(result.verdict, ResultVerdict::Success, "{}", result.stderr);
        assert_eq!(result.stdout.trim(), "ran");
        consumed += result.wall_millis;
    }
    let result = fixture.run("lane-capped", 4, &config);
    assert_eq!(result.verdict, ResultVerdict::CapRefused);
    assert_eq!(result.stdout, "");
    let refusal = result.refusal.expect("cap refusal");
    assert_eq!(refusal.rule, RefusalRule::RunBudgetExhausted);
    assert_eq!(refusal.cap, Some(RefusalCap::RunCap));
    assert_eq!(
        (refusal.cap_limit, refusal.count_reached),
        (Some(2), Some(2))
    );
    assert_eq!(
        refusal.message,
        "registered run cap has been consumed; continue with READY FOR VERIFY"
    );

    let result = fixture.run("lane-cooling", 2, &config);
    assert_eq!(result.stdout.trim(), "ran", "{}", result.stderr);
    let result = fixture.run("lane-cooling", 3, &config);
    assert_eq!(result.verdict, ResultVerdict::Refused);
    assert_eq!(result.stdout, "");
    assert_eq!(
        result.refusal.expect("cooldown refusal").rule,
        RefusalRule::RunCooldownActive
    );

    let status = fixture.gateway.status().expect("status");
    let [capped, cooling] = &status.lanes[..] else {
        panic!("two lanes");
    };
    assert_eq!((capped.runs_consumed, capped.runs_remaining), (2, 0));
    assert_eq!(capped.commands["clippy"].wall_millis_consumed, consumed);
    assert_eq!((cooling.runs_consumed, cooling.runs_remaining), (1, 1));
}

/// Standard output comes first, and each stream keeps its byte order. Output of exactly the
/// limit stays in the result.
///
/// ´test:unit:windows-long-output-is-published-in-ordered-chunks´
#[test]
fn windows_long_output_is_published_in_ordered_chunks() {
    let fixture = Fixture::new();
    fixture.register_with_snapshot(LANE, BudgetPolicy::default());
    let config = fixture.config("echo abcdefgh&echo ijklmnop>&2&rem");
    let result = fixture.run(LANE, 2, &config);
    assert_eq!(result.verdict, ResultVerdict::Success, "{}", result.stderr);
    let worktree = &fixture.registration.worktree;
    let published = || -> OperationResult {
        let source = fs::read(worktree.join(".lane").join("result.json")).expect("result");
        serde_json::from_slice(&source).expect("result shape")
    };

    write_result(worktree, &result, 4).expect("chunked publication");
    let manifest = published();
    assert_eq!(
        (manifest.stdout.as_str(), manifest.stderr.as_str()),
        ("", "")
    );
    let chunks: Vec<_> = manifest
        .output_chunks
        .iter()
        .enumerate()
        .map(|(index, reference)| {
            let source = fs::read(worktree.join(".lane").join(&reference.file)).expect("chunk");
            let chunk: OutputChunk = serde_json::from_slice(&source).expect("chunk shape");
            assert_eq!((chunk.index, reference.index), (index, index));
            assert_eq!(chunk.stream, reference.stream);
            assert_eq!(chunk.seq, Some(2));
            (chunk.stream, chunk.data)
        })
        .collect();
    let expected = [
        (OutputStream::Stdout, "abcd"),
        (OutputStream::Stdout, "efgh"),
        (OutputStream::Stdout, "\r\n"),
        (OutputStream::Stderr, "ijkl"),
        (OutputStream::Stderr, "mnop"),
        (OutputStream::Stderr, "\r\n"),
    ]
    .map(|(stream, data)| (stream, data.to_owned()));
    assert_eq!(chunks, expected);
    assert!(
        matches!(
            fixture.events(LANE).last(),
            Some(AuditEvent::Result { result: audited })
                if audited.stdout == "abcdefgh\r\n"
                    && audited.stderr == "ijklmnop\r\n"
                    && audited.output_chunks.is_empty()
        ),
        "the audit keeps both streams whole"
    );

    write_result(worktree, &result, 20).expect("whole publication");
    let whole = published();
    assert_eq!(whole.output_chunks.len(), 0);
    assert_eq!(whole.stdout, "abcdefgh\r\n");
}

/// The junction leads to a file outside the worktree. Neither the link nor that file is in the
/// pushed tree, and the lane's index and head keep their bytes.
///
/// ´test:unit:windows-snapshot-reaches-the-mirror-without-linked-content´
#[test]
fn windows_snapshot_reaches_the_mirror_without_linked_content() {
    let fixture = Fixture::with_commit();
    let worktree = &fixture.registration.worktree;
    let outside = fixture.root.join("outside");
    let nested = worktree.join("nested");
    let lane = worktree.join(".lane");
    for directory in [&outside, &nested, &lane] {
        fs::create_dir(directory).expect("directory");
    }
    fs::write(outside.join("secret.txt"), "outside\n").expect("outside file");
    fs::write(nested.join("new.txt"), "new\n").expect("untracked file");
    fs::write(lane.join("request.json"), PUSH).expect("transport file");
    let tracked = worktree.join("packages").join("part").join("tracked.txt");
    fs::write(tracked, "changed\n").expect("tracked edit");
    let link = nested.join("link");
    junction(&link, &outside);
    let lane_state =
        || ["index", "HEAD"].map(|name| fs::read(worktree.join(".git").join(name)).expect(name));
    let before = lane_state();

    let result = fixture.push(1);
    assert_eq!(result.verdict, ResultVerdict::Success, "{}", result.stderr);
    assert!(
        result
            .stdout
            .contains("omitted 1 sandbox placeholder path(s)"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.trim_end().ends_with(": nested/new.txt"),
        "{}",
        result.stdout
    );
    let commit = result.commit_id.expect("snapshot");
    assert_eq!(
        fixture.mirror_git(&["rev-parse", "refs/lanes/gateway/lane-a"]),
        commit
    );
    let tree = fixture.mirror_git(&["ls-tree", "-r", "--name-only", &commit]);
    assert_eq!(
        tree.lines().collect::<Vec<_>>(),
        [
            "nested/new.txt",
            "packages/part/Cargo.toml",
            "packages/part/tracked.txt"
        ]
    );
    let blob = format!("{commit}:packages/part/tracked.txt");
    assert_eq!(fixture.mirror_git(&["show", &blob]), "changed");
    assert_eq!(lane_state(), before);
    assert!(link.is_symlink());
    assert!(outside.join("secret.txt").is_file());
}

/// The mirror loses its head file and gets it back, and the snapshot goes and returns with it.
///
/// ´test:unit:windows-failed-push-withdraws-the-older-snapshot´
#[test]
fn windows_failed_push_withdraws_the_older_snapshot() {
    let fixture = Fixture::with_commit();
    let config = fixture.config("echo ran&rem");
    let mirror = fixture.root.join("mirror.git");
    let (head, away) = (mirror.join("HEAD"), mirror.join("HEAD.away"));
    assert_eq!(fixture.push(1).verdict, ResultVerdict::Success);

    fs::rename(&head, &away).expect("mirror disabled");
    let failed = fixture.push(2);
    assert_eq!(failed.commit_id, None);
    assert_eq!(
        failed.refusal.expect("push refusal").rule,
        RefusalRule::MirrorPushFailed
    );
    let stale = fixture.run(LANE, 3, &config);
    assert_eq!(stale.stdout, "");
    assert_eq!(
        stale.refusal.expect("run refusal").rule,
        RefusalRule::NoSnapshot
    );

    fs::rename(&away, &head).expect("mirror restored");
    let restored = fixture.push(3);
    assert_eq!(restored.verdict, ResultVerdict::Success);
    let run = fixture.run(LANE, 4, &config);
    assert_eq!(run.stdout.trim(), "ran", "{}", run.stderr);
    assert_eq!(run.commit_id, restored.commit_id);
}

/// The path of a file directly below `.lane` as the lane's worker sees it.
fn lane_file(worktree: &Path, name: &str) -> PathBuf {
    worktree.join(".lane").join(name)
}

/// Rules that hold for every registration text, and the values of absent settings. The state
/// root of an unset environment is judged on host paths.
///
/// ´test:unit:windows-registration-rules-and-defaults-hold´
#[test]
fn windows_registration_rules_and_defaults_hold() {
    let source = registration_source(LANE, Path::new(r"C:\worktree"));
    let registration = Registration::from_toml(&source).expect("absent settings");
    assert_eq!(registration.budgets.run_cap, 20);
    assert_eq!(registration.budgets.cooldown_seconds, 5);
    assert_eq!(registration.proposal_timeout_seconds, 600);

    let refused = |source: &str| Registration::from_toml(source).expect_err("refusal").rule;
    assert_eq!(
        refused(&format!("surprise = true\n{source}")),
        RegistrationRule::MalformedToml
    );
    let base = "0".repeat(40);
    for (from, to, rule) in [
        (base.as_str(), "HEAD", RegistrationRule::InvalidBaseCommit),
        (
            "node:/srv/lane.git",
            "  ",
            RegistrationRule::EmptyMirrorRemote,
        ),
    ] {
        assert_eq!(refused(&source.replace(from, to)), rule);
    }
    let mut empty = registration;
    empty.commands.clear();
    assert_eq!(
        empty.validate().expect_err("empty roster").rule,
        RegistrationRule::EmptyCommandRoster
    );

    let state = |configured: Option<&str>, xdg: Option<&str>, home: Option<&str>| {
        Gateway::from_environment_values(
            configured.map(PathBuf::from),
            xdg.map(PathBuf::from),
            home.map(PathBuf::from),
        )
        .map(|gateway| gateway.state_dir().to_path_buf())
    };
    let (xdg, home) = (Some(r"D:\state"), Some(r"D:\home"));
    for (configured, xdg, expected) in [
        (Some(r"D:\own"), xdg, r"D:\own"),
        (Some(""), xdg, r"D:\state\lane-gateway"),
        (None, Some(""), r"D:\home\.local\state\lane-gateway"),
        (None, None, r"D:\home\.local\state\lane-gateway"),
    ] {
        let resolved = state(configured, xdg, home).expect("state root");
        assert_eq!(resolved, Path::new(expected));
    }
    for home in [None, Some("")] {
        assert!(matches!(
            state(None, None, home),
            Err(GatewayError::HomeUnavailable)
        ));
    }
}

/// Validation alone consumes no run.
///
/// ´test:unit:windows-each-operation-is-accepted-in-sequence´
#[test]
fn windows_each_operation_is_accepted_in_sequence() {
    let fixture = Fixture::new();
    fixture.register_with_snapshot(LANE, BudgetPolicy::default());
    for request in [
        PUSH,
        r#"{"schema":1,"seq":2,"op":"run","command":"clippy"}"#,
        r#"{"schema":1,"seq":3,"op":"propose","argv":["cargo","metadata"],"reason":"fixture"}"#,
    ] {
        let validated = fixture.gateway.validate_request(LANE, request);
        assert!(validated.expect("validation").is_accepted(), "{request}");
    }
    let status = fixture.gateway.status().expect("status");
    let [lane] = &status.lanes[..] else {
        panic!("one lane");
    };
    assert_eq!(lane.seq_watermark, Some(3));
    assert_eq!((lane.runs_consumed, lane.runs_remaining), (0, 20));
}

/// The source of a registered lane beside its stored copy is no stray file. Neither the report
/// nor an inspection rewrites a record.
///
/// ´test:unit:windows-status-names-stray-files-and-changes-no-record´
#[test]
fn windows_status_names_stray_files_and_changes_no_record() {
    let fixture = Fixture::registered();
    let gateway = &fixture.gateway;
    let state = gateway.state_dir();
    for name in ["dropped.toml", "lane-a.toml"] {
        fs::write(state.join(name), "source\n").expect("registration source");
    }
    gateway.validate_request(LANE, PUSH).expect("validation");
    let records = || {
        [
            state.join("audit").join("lane-a.jsonl"),
            state.join("watermarks").join(LANE),
        ]
        .map(|path| {
            let modified = fs::metadata(&path).and_then(|metadata| metadata.modified());
            (
                fs::read(&path).expect("record"),
                modified.expect("record time"),
            )
        })
    };
    let before = records();
    for request in [r#"{"schema":1,"seq":2,"op":"push"}"#, "malformed"] {
        gateway.check_request(LANE, request).expect("inspection");
    }
    let status = gateway.status().expect("status");
    assert_eq!(status.unregistered_toml_files, ["dropped.toml"]);
    assert_eq!(records(), before);
}

/// An empty untracked file is a placeholder only below a hidden name at the top of the worktree.
/// A push without one carries no note about them.
///
/// ´test:unit:windows-empty-files-below-a-hidden-top-name-are-omitted´
#[test]
fn windows_empty_files_below_a_hidden_top_name_are_omitted() {
    let fixture = Fixture::with_commit();
    let worktree = &fixture.registration.worktree;
    let masked = worktree.join(".masked");
    let nested = worktree.join("packages").join("part").join(".fixture");
    for directory in [&masked, &nested] {
        fs::create_dir(directory).expect("hidden directory");
        fs::write(directory.join("empty.txt"), "").expect("empty file");
    }
    fs::write(worktree.join(".maskedrc"), "").expect("empty hidden file");
    fs::write(worktree.join("empty.txt"), "").expect("empty file");
    let push = |seq| {
        let result = fixture.push(seq);
        assert_eq!(result.verdict, ResultVerdict::Success, "{}", result.stderr);
        let commit = result.commit_id.expect("snapshot");
        let tree = fixture.mirror_git(&["ls-tree", "-r", "--name-only", &commit]);
        assert_eq!(
            tree.lines().collect::<Vec<_>>(),
            [
                "empty.txt",
                "packages/part/.fixture/empty.txt",
                "packages/part/Cargo.toml",
                "packages/part/tracked.txt"
            ]
        );
        result.stdout
    };
    let note = push(1);
    assert!(
        note.contains("omitted 2 sandbox placeholder path(s)"),
        "{note}"
    );
    fs::remove_dir_all(masked).expect("placeholder removed");
    fs::remove_file(worktree.join(".maskedrc")).expect("placeholder removed");
    let note = push(2);
    assert!(!note.contains("sandbox placeholder"), "{note}");
}

/// A package that only the snapshot has is found. A name that only a folder has is refused with
/// the package name in that folder.
///
/// ´test:unit:windows-registered-packages-are-resolved-in-the-snapshot´
#[test]
fn windows_registered_packages_are_resolved_in_the_snapshot() {
    let fixture = Fixture::with_commit();
    for (folder, name) in [("added", "added"), ("short", "long-short")] {
        let package = fixture.registration.worktree.join("packages").join(folder);
        fs::create_dir(&package).expect("package");
        let manifest = format!("[package]\nname = \"{name}\"\n");
        fs::write(package.join("Cargo.toml"), manifest).expect("manifest");
    }
    let config = ServeConfig::for_gateway(&fixture.gateway);
    let push = |lane: &str, package: &str| {
        let mut registration = fixture.registration.clone();
        lane.clone_into(&mut registration.lane);
        registration.packages = vec![package.to_owned()];
        let test = registration.commands.get_mut("test").expect("test command");
        test.argv = ["cargo", "test", "--package", package]
            .map(str::to_owned)
            .to_vec();
        fixture.register(&registration);
        fixture.process(lane, PUSH, &config)
    };
    let added = push("lane-added", "added");
    assert_eq!(added.verdict, ResultVerdict::Success, "{}", added.stderr);
    let absent = push("lane-absent", "short");
    assert_eq!(absent.verdict, ResultVerdict::Refused);
    assert_eq!(
        absent.refusal.expect("package refusal").rule,
        RefusalRule::PackageAllowlistUnresolved
    );
    assert!(absent.stderr.contains("long-short"), "{}", absent.stderr);
}

/// Only the reserved code of the transport and a runner that cannot start refuse a run. A run
/// over its budget and a failed command keep the snapshot they ran on. The target directory below a
/// configured root is the one that the runner receives.
///
/// ´test:unit:windows-runner-outcomes-become-typed-results´
#[test]
fn windows_runner_outcomes_become_typed_results() {
    let mut fixture = Fixture::new();
    let budgets = BudgetPolicy {
        run_cap: 20,
        cooldown_seconds: 0,
    };
    fixture.register_with_snapshot(LANE, budgets.clone());
    let clippy = fixture.registration.commands.get_mut("clippy");
    clippy.expect("clippy command").wall_budget_seconds = 1;
    fixture.register_with_snapshot("lane-slow", budgets);

    let absent = text(&fixture.root.join("absent.exe"));
    let absent = ServeConfig::for_gateway(&fixture.gateway).with_runner_prefix(vec![absent]);
    let slow = fixture
        .config("ping -n 60 127.0.0.1&rem")
        .with_runner_termination_grace(Duration::from_millis(200));
    let lost = Some(RefusalRule::RunnerConnectionLost);
    let failed = Some(RefusalRule::RunnerFailed);
    for (lane, seq, config, verdict, rule, code) in [
        (
            LANE,
            2,
            fixture.config("exit 1&rem"),
            ResultVerdict::Success,
            None,
            Some(1),
        ),
        (
            LANE,
            3,
            fixture.config("exit 255&rem"),
            ResultVerdict::Refused,
            lost,
            Some(255),
        ),
        (LANE, 4, absent, ResultVerdict::Refused, failed, None),
        ("lane-slow", 2, slow, ResultVerdict::OverBudget, None, None),
    ] {
        let result = fixture.run(lane, seq, &config);
        assert_eq!(result.verdict, verdict, "{}", result.stderr);
        let refusal = result.refusal.as_ref();
        assert_eq!(refusal.map(|refusal| refusal.rule), rule);
        assert_eq!(refusal.and_then(|refusal| refusal.seq), rule.map(|_| seq));
        if let Some(code) = code {
            assert_eq!(result.exit_code, code);
        }
        assert_eq!(result.commit_id, Some("a".repeat(40)));
        assert!(matches!(
            fixture.events(lane).last(),
            Some(AuditEvent::Result { result: audited }) if **audited == result
        ));
    }

    let config = fixture
        .config("echo %CARGO_TARGET_DIR%&rem")
        .with_cargo_target_root("/srv/targets");
    let result = fixture.run(LANE, 5, &config);
    let checkout = text(&fixture.registration.mirror_checkout);
    let digest = crate::sha256::digest_hex(checkout.as_bytes());
    let target = format!("/srv/targets/lane-gateway-{}", &digest[..16]);
    assert_eq!(result.cargo_target_dir, Some(PathBuf::from(&target)));
    assert_eq!(result.stdout.trim(), target, "{}", result.stderr);
    assert!(matches!(
        fixture.events(LANE).last(),
        Some(AuditEvent::Result { result: audited }) if **audited == result
    ));
}

/// Every kind of result is published byte for byte, a proposal's in both of its files. A result
/// of another schema or sequence is refused before a folder exists.
///
/// ´test:unit:windows-published-results-keep-their-exact-text´
#[test]
fn windows_published_results_keep_their_exact_text() {
    const LIMIT: usize = 1024;
    let fixture = Fixture::new();
    let worktree = &fixture.registration.worktree;
    let mut old = OperationResult::pending_proposal(17, 1, 1_800);
    assert!(matches!(
        write_proposal_result(worktree, 18, &old, LIMIT),
        Err(GatewayError::CorruptState("proposal_result_schema"))
    ));
    old.schema = 1;
    assert!(matches!(
        write_result(worktree, &old, LIMIT),
        Err(GatewayError::CorruptState("result_schema"))
    ));
    assert!(matches!(
        write_proposal_result(worktree, 17, &old, LIMIT),
        Err(GatewayError::CorruptState("proposal_result_schema"))
    ));
    assert!(!worktree.join(".lane").exists());

    let commit = Some("a".repeat(40));
    let pushed =
        OperationResult::success(17, Operation::Push, 1, commit, String::new(), String::new());
    let mut run = OperationResult::completed_run(
        17,
        2,
        "b".repeat(40),
        0,
        "green\n".to_owned(),
        String::new(),
    );
    run.command = Some("test".to_owned());
    run.queue_wait_ms = Some(7);
    for (result, expected) in [
        (
            pushed,
            r#"{"schema":2,"seq":17,"operation":"push","exit_code":0,"wall_millis":1,"verdict":"success","commit_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stdout":"","stderr":""}"#,
        ),
        (
            run,
            r#"{"schema":2,"seq":17,"operation":"run","command":"test","exit_code":0,"wall_millis":2,"queue_wait_ms":7,"verdict":"success","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","stdout":"green\n","stderr":""}"#,
        ),
        (
            OperationResult::pending_proposal(17, 1, 1_800),
            r#"{"schema":2,"seq":17,"operation":"propose","exit_code":0,"wall_millis":1,"verdict":"pending","proposal_timeout_seconds":1800,"stdout":"","stderr":""}"#,
        ),
        (
            OperationResult::parked_proposal(17, 1, 1_800),
            r#"{"schema":2,"seq":17,"operation":"propose","exit_code":0,"wall_millis":1,"verdict":"parked","proposal_timeout_seconds":1800,"stdout":"","stderr":""}"#,
        ),
        (
            OperationResult::denied_proposal(17, 1, "outside lane scope"),
            r#"{"schema":2,"seq":17,"operation":"propose","exit_code":1,"wall_millis":1,"verdict":"denied","refusal":{"schema":2,"rule":"proposal_denied","message":"orchestrator denied the proposed command","seq":17,"reason":"outside lane scope"},"stdout":"","stderr":""}"#,
        ),
        (
            OperationResult::expired_proposal(
                17,
                1,
                "another way",
                ProposalExpiryReason::Abandoned,
            ),
            r#"{"schema":2,"seq":17,"operation":"propose","exit_code":1,"wall_millis":1,"verdict":"expired","refusal":{"schema":2,"rule":"proposal_expired","message":"proposal was explicitly expired","seq":17,"reason":"another way","expiry_reason":"abandoned"},"stdout":"","stderr":""}"#,
        ),
    ] {
        let published = |name: &str| fs::read_to_string(lane_file(worktree, name)).expect(name);
        write_result(worktree, &result, LIMIT).expect("current result");
        assert_eq!(published("result.json"), format!("{expected}\n"));
        if result.operation == Some(Operation::Propose) {
            write_proposal_result(worktree, 17, &result, LIMIT).expect("proposal result");
            assert_eq!(published(r"proposals\17.json"), format!("{expected}\n"));
        }
    }
}

/// A folder in place of the first output file is named by the class of that file.
///
/// ´test:unit:windows-blocked-output-file-is-named-by-its-class´
#[test]
fn windows_blocked_output_file_is_named_by_its_class() {
    let fixture = Fixture::new();
    let worktree = &fixture.registration.worktree;
    fs::create_dir_all(lane_file(worktree, "result-5-0000.json")).expect("blocked output file");
    let output = "x".repeat(1024);
    let result = OperationResult::success(5, Operation::Push, 1, None, output, String::new());
    let Err(GatewayError::WorkerFile(failure)) = write_result(worktree, &result, 512) else {
        panic!("a worker file failure");
    };
    assert_eq!(failure.path_class, WorkerPathClass::OutputChunk);
    assert_eq!(failure.defect, WorkerPathDefect::Directory);
}

/// A terminal result replaces a current result that is no result of the present schema, and the
/// audit names the kind of defect once. An absent or older result is replaced without a record.
///
/// ´test:unit:windows-defective-current-result-is-replaced-and-audited´
#[test]
fn windows_defective_current_result_is_replaced_and_audited() {
    let fixture = Fixture::registered();
    let registration = &fixture.registration;
    let result = OperationResult::denied_proposal(4, 1, "fixture");
    let older = OperationResult::denied_proposal(3, 1, "fixture");
    let mut old_schema = serde_json::to_value(&result).expect("result");
    let mut old_refusal = old_schema.clone();
    old_schema["schema"] = 1.into();
    old_refusal["refusal"]["schema"] = 1.into();
    let shape = Some(ResultProjectionReplacementReason::InvalidShape);
    let older = serde_json::to_vec(&older).expect("result");
    for (stored, reason) in [
        (None, None),
        (Some(older), None),
        (
            Some(old_schema.to_string().into_bytes()),
            Some(ResultProjectionReplacementReason::WrongSchema),
        ),
        (Some(old_refusal.to_string().into_bytes()), shape),
        (Some(b"{}".to_vec()), shape),
        (Some(b"\xff".to_vec()), shape),
    ] {
        let before = fixture.events(LANE).len();
        let path = lane_file(&registration.worktree, "result.json");
        if let Some(stored) = stored {
            fs::write(&path, stored).expect("current result");
        }
        fixture
            .gateway
            .publish_terminal_proposal_result(registration, &result, 1024)
            .expect("publication");
        let current: OperationResult =
            serde_json::from_slice(&fs::read(path).expect("result")).expect("result shape");
        assert_eq!(current, result);
        let expected: Vec<_> = reason
            .map(|reason| AuditEvent::ResultProjectionReplaced { seq: 4, reason })
            .into_iter()
            .collect();
        assert_eq!(fixture.events(LANE)[before..], expected);
    }
}

/// Equal events are separate records. Each changed copy of a written record stops the reader at
/// its own line.
///
/// ´test:unit:windows-audit-records-of-another-shape-stop-the-reader´
#[test]
fn windows_audit_records_of_another_shape_stop_the_reader() {
    const SHAPE: &str = "line is not valid JSON for the audit record schema";
    let fixture = Fixture::registered();
    let config = ServeConfig::for_gateway(&fixture.gateway);
    let unknown = r#"{"schema":1,"seq":1,"op":"run","command":"unknown"}"#;
    let result = Box::new(fixture.process(LANE, unknown, &config));
    let verdict = AuditEvent::Verdict {
        actor: AuditActor::Orchestrator,
        verdict: ProposalVerdict {
            seq: 4,
            decision: VerdictDecision::Denied,
            reason: Some("fixture".to_owned()),
            expiry_reason: None,
            wall_millis: 0,
        },
    };
    let change = AuditEvent::RegistrationChange {
        actor: AuditActor::Orchestrator,
        change: RegistrationChange {
            proposal_seq: 4,
            command: "added".to_owned(),
            argv: vec!["cargo".to_owned()],
            wall_budget_seconds: 60,
        },
    };
    for event in [
        AuditEvent::Result { result },
        verdict.clone(),
        verdict.clone(),
        change,
    ] {
        fixture.gateway.append_audit(LANE, event).expect("record");
    }
    let events = fixture.events(LANE);
    assert_eq!(events.len(), 6);
    assert_eq!(events[3..5], [verdict.clone(), verdict]);

    let audit = fixture.gateway.state_dir().join("audit");
    let path = audit.join("lane-a.jsonl");
    let source = fs::read_to_string(&path).expect("audit");
    let refused = |line: &str, expected: &str| {
        fs::write(&path, format!("{source}{line}\n")).expect("audit with a changed copy");
        let error = fixture.gateway.audit_records(LANE).expect_err(line);
        assert_eq!(
            error.to_string(),
            format!(
                "gateway audit state is invalid: {expected} at {}:7",
                path.display()
            )
        );
        assert!(matches!(error, GatewayError::CorruptAudit { line: 7, .. }));
    };
    refused("not json at all", SHAPE);
    for (row, object, field, value) in [
        (1, "/event/refusal", "tier", Some("tier2_run".into())),
        (1, "/event/refusal", "rule", Some("not_yet_served".into())),
        (2, "/event/result/refusal", "schema", Some(1.into())),
        (2, "/event/result", "verdict", None),
        (2, "/event/result", "stdout", None),
        (2, "/event/result", "stderr", None),
        (3, "/event", "actor", Some("gateway".into())),
        (3, "/event", "actor", None),
        (5, "/event", "actor", None),
        (0, "", "schema", Some(serde_json::Value::from(1))),
    ] {
        let line = source.lines().nth(row).expect("written record");
        let mut record: serde_json::Value = serde_json::from_str(line).expect("record shape");
        let changed = record.pointer_mut(object).and_then(|at| at.as_object_mut());
        let changed = changed.expect("changed object");
        match value {
            Some(value) => drop(changed.insert(field.to_owned(), value)),
            None => assert!(changed.remove(field).is_some(), "{field}"),
        }
        let expected = if object.is_empty() {
            "audit schema is not the current schema"
        } else {
            SHAPE
        };
        refused(&record.to_string(), expected);
    }
}

/// A stored verdict settles its proposal only in the present shape.
///
/// ´test:unit:windows-stored-verdict-of-another-shape-is-refused´
#[test]
fn windows_stored_verdict_of_another_shape_is_refused() {
    let fixture = Fixture::registered();
    let folder = fixture.gateway.state_dir().join("proposal-verdicts");
    let path = folder.join(LANE).join("1.json");
    let settled = || fixture.gateway.resolution_exists(LANE, 1);
    assert!(!settled().expect("absent verdict"));
    fs::create_dir_all(folder.join(LANE)).expect("verdict folder");
    let source = r#"{"schema":1,"actor":"orchestrator","verdict":{"seq":1,"decision":"denied","wall_millis":1},"resolved_unix_ms":1}"#;
    fs::write(&path, source).expect("verdict");
    assert!(settled().expect("present shape"));
    for (from, to) in [
        ("denied", "timed_out"),
        ("orchestrator", "gateway"),
        (r#","wall_millis":1"#, ""),
    ] {
        fs::write(&path, source.replace(from, to)).expect("verdict");
        assert!(
            matches!(
                settled(),
                Err(GatewayError::CorruptState("proposal_verdict"))
            ),
            "{from}"
        );
    }
}

/// The refusal names the holder and the file, and leaves both the lock and the audit alone. Only
/// the start of the service removes a lock that names no holder.
///
/// ´test:unit:windows-busy-lane-names-the-lock-and-its-holder´
#[test]
fn windows_busy_lane_names_the_lock_and_its_holder() {
    let fixture = Fixture::registered();
    let gateway = &fixture.gateway;
    let lock = gateway.state_dir().join("locks").join(LANE);
    let own = std::process::id();
    for (record, holder) in [
        (own.to_string(), format!("held by pid {own}")),
        (
            "no-number".to_owned(),
            "malformed or unreadable lock record: no pid parseable".to_owned(),
        ),
    ] {
        fs::write(&lock, &record).expect("lock");
        let error = gateway.deregister(LANE).expect_err("busy lane");
        assert_eq!(
            error.to_string(),
            format!(
                "lane already has an action in flight ({holder}, {})",
                lock.display()
            )
        );
        assert_eq!(fs::read_to_string(&lock).expect("kept lock"), record);
        assert_eq!(fixture.events(LANE), []);
    }
    let reaped = gateway.reconcile_action_locks().expect("start");
    assert_eq!(reaped.as_deref(), Some(LANE));
    assert!(!lock.exists());
    assert_eq!(
        fixture.events(LANE),
        [AuditEvent::ActionLockReaped {
            lane: LANE.to_owned(),
            pid: None,
            reason: ActionLockReapReason::MalformedOrUnreadable,
        }]
    );
}

/// This process publishes the heartbeat, so only its age decides.
///
/// ´test:unit:windows-heartbeat-is-stale-after-two-intervals´
#[test]
fn windows_heartbeat_is_stale_after_two_intervals() {
    let heartbeat = ServeHeartbeat::new(std::process::id(), 1_000, 10);
    assert_eq!(heartbeat_liveness(&heartbeat, 1_020), ServeLiveness::Alive);
    assert_eq!(
        heartbeat_liveness(&heartbeat, 1_021),
        ServeLiveness::Dead(ServeDeathReason::HeartbeatStale)
    );
}

/// A zero margin ends a request, an approval and the service before an effect.
///
/// ´test:unit:windows-zero-approval-margin-is-refused-everywhere´
#[test]
fn windows_zero_approval_margin_is_refused_everywhere() {
    let fixture = Fixture::registered();
    let gateway = &fixture.gateway;
    let valid = fixture.config("rem");
    assert!(matches!(
        gateway.approve_proposal("lane-b", 1, false, None, &valid),
        Err(GatewayError::UnregisteredLane)
    ));
    let zero = valid.with_approve_deadline_margin_seconds(0);
    let refused = |error: GatewayError| matches!(error, GatewayError::InvalidServeConfig);
    let request = gateway.process_request(LANE, PUSH, &zero);
    assert!(request.is_err_and(refused));
    let approval = gateway.approve_proposal(LANE, 1, false, None, &zero);
    assert!(approval.is_err_and(refused));
    let service = supervise_serve(gateway, &zero, |_publisher| panic!("the service started"));
    assert!(service.is_err_and(refused));
    assert_eq!(gateway.request_watermark(LANE).expect("watermark"), None);
    assert_eq!(fixture.events(LANE), []);
}

fn read_state<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&fs::read(path).expect("state file")).expect("state shape")
}

/// The supervision takes the stop paths of its whole process over, and the margin comes from the
/// environment, so each case has a process of its own.
///
/// ´test:unit:windows-supervised-failures-leave-a-crash-report´
#[test]
fn windows_supervised_failures_leave_a_crash_report() {
    let fixture = Fixture::new();
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    let program = std::env::current_exe().expect("test program");
    let runner = serde_json::json!([program]).to_string();
    for margin in ["0", "1"] {
        let mut environment: Vec<(OsString, OsString)> = vec![
            (STATE_ENV.into(), fixture.gateway.state_dir().into()),
            (MARGIN_ENV.into(), margin.into()),
            ("LANE_GATEWAY_RUNNER_ARGV".into(), runner.clone().into()),
        ];
        for kept in ["PATH", "SystemRoot", "TEMP"] {
            if let Some(value) = std::env::var_os(kept) {
                environment.push((kept.into(), value));
            }
        }
        let mut unit = spawn(StartRecord {
            program: program.clone(),
            arguments: [
                &format!("{module}::windows_supervision_role"),
                "--exact",
                "--ignored",
            ]
            .map(OsString::from)
            .to_vec(),
            environment,
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Pipe,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        })
        .expect("child");
        let ended = unit.wait(Some(PATIENCE)).expect("wait");
        assert!(unit.end(1, PATIENCE).expect("end"));
        let mut report = String::new();
        let mut stdout = unit.stdout.take().expect("child output");
        stdout.read_to_string(&mut report).expect("child output");
        assert_eq!(ended, Wait::Exited(0), "{report}");
        assert!(report.contains("1 passed"), "{report}");
    }
    // The last case of the child leaves a folder there, so its checks ran.
    assert!(fixture.gateway.serve_crash_path().is_dir());
}

/// The child's side: read the margin and let the supervised loop fail in each way.
///
/// ´test:unit:windows-supervision-role´
#[test]
#[ignore = "runs as the child of the supervision test"]
fn windows_supervision_role() {
    let Some(state) = std::env::var_os(STATE_ENV) else {
        return;
    };
    let gateway = Gateway::new(state);
    let config = ServeConfig::from_environment(&gateway);
    if std::env::var_os(MARGIN_ENV) == Some("0".into()) {
        assert!(matches!(config, Err(GatewayError::InvalidServeConfig)));
        return;
    }
    let config = config.expect("positive margin");
    assert_eq!(config.approve_deadline_margin_seconds(), 1);
    let crash = gateway.serve_crash_path();
    let heartbeat = gateway.serve_heartbeat_path();
    let supervise = |fail: fn(&Gateway) -> Result<(), GatewayError>| {
        supervise_serve(&gateway, &config, |_publisher| fail(&gateway)).expect_err("failure")
    };
    let broken = |_: &Gateway| Err(GatewayError::CorruptState("fixture"));

    assert!(matches!(
        supervise(broken),
        GatewayError::CorruptState("fixture")
    ));
    let report: ServeCrashReport = read_state(&crash);
    assert_eq!(report.pid, std::process::id());
    assert_eq!(
        read_state::<serde_json::Value>(&crash),
        serde_json::json!({
            "schema": 1,
            "pid": report.pid,
            "started_unix_ms": report.started_unix_ms,
            "failed_unix_ms": report.failed_unix_ms,
            "last_activity_unix_ms": report.last_activity_unix_ms,
            "failure_kind": "error",
            "message": "gateway fixture state is invalid"
        })
    );
    let stopped: ServeHeartbeat = read_state(&heartbeat);
    assert_eq!(stopped.stop_reason, Some(ServeStopReason::Error));

    let text_panic: fn(&Gateway) -> _ = |_| panic!("controlled panic");
    let other_panic: fn(&Gateway) -> _ = |_| std::panic::panic_any(17_u8);
    for (panic, message) in [
        (text_panic, "controlled panic"),
        (other_panic, "non-string panic payload"),
    ] {
        assert!(matches!(
            supervise(panic),
            GatewayError::ServePanicked(found) if found == message
        ));
        let report: ServeCrashReport = read_state(&crash);
        assert_eq!(report.failure_kind, ServeFailureKind::Panic);
        assert_eq!(report.message, message);
        let stopped: ServeHeartbeat = read_state(&heartbeat);
        assert_eq!(stopped.process_state, ServeProcessState::Stopped);
        assert_eq!(stopped.stop_reason, Some(ServeStopReason::Panic));
    }

    gateway.ensure_layout().expect("layout");
    let audit = gateway.state_dir().join("audit").join("lane-a.jsonl");
    fs::write(audit, "not json at all\n").expect("corrupt audit");
    let error = supervise(|gateway| gateway.audit_records(LANE).map(drop));
    assert!(matches!(error, GatewayError::CorruptAudit { line: 1, .. }));
    let report: ServeCrashReport = read_state(&crash);
    assert_eq!(report.message, error.to_string());

    fs::remove_file(&heartbeat).expect("heartbeat removed");
    fs::create_dir(&heartbeat).expect("blocked heartbeat");
    assert!(matches!(
        supervise(|_| panic!("the loop started")),
        GatewayError::HeartbeatPublisherFailed
    ));
    let report: ServeCrashReport = read_state(&crash);
    assert_eq!(report.message, "serve heartbeat publisher failed");
    fs::remove_dir(&heartbeat).expect("heartbeat path free");

    fs::remove_file(&crash).expect("report removed");
    fs::create_dir(&crash).expect("blocked report");
    let error = supervise(broken);
    assert!(matches!(error, GatewayError::CrashReportWriteFailed { .. }));
    assert_eq!(
        error.to_string(),
        "gateway fixture state is invalid; serve crash report write failed"
    );
    for entry in fs::read_dir(gateway.state_dir()).expect("listing") {
        let name = entry.expect("entry").file_name();
        assert!(!name.to_string_lossy().starts_with(".serve-"), "{name:?}");
    }
}
