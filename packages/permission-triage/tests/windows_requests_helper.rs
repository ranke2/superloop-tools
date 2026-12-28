//! The built requests helper on Windows, at the calling account.
//!
//! A junction carries every proof that a link is refused, because it needs no privilege. The host
//! confirms no durability, so every change ends in a named refusal; its transitions are proved
//! through the store-free snapshot form and through previews.

#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use permission_triage::role::local_path;
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role};

const JOURNAL: &str = "escalations.jsonl";
/// The reason that a refused link alone produces.
const LINK: &str = "is a link or another reparse point";

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// The owner's rule plus one reader, which no private object may carry.
fn readable() -> AccessPolicy {
    AccessPolicy::owner_and_readers(
        Principal::current().expect("own identity"),
        Principal::for_role("reader", Role::Run("one")).expect("reader"),
    )
}

fn make_directory(parent: &Path, name: &str, policy: &AccessPolicy) {
    let held = Dir::open_root(parent).expect("held parent");
    create_dir_with(&held, OsStr::new(name), policy).expect("directory");
}

fn make_file(parent: &Path, name: &str, policy: &AccessPolicy, content: &str) {
    let held = Dir::open_root(parent).expect("held parent");
    create_new_with(&held, OsStr::new(name), policy)
        .expect("file")
        .write_all(content.as_bytes())
        .expect("content");
}

/// Move `path` aside and make a junction to it in its place.
fn replace_with_junction(path: &Path) {
    let target = path.with_extension("target");
    fs::rename(path, &target).expect("moved target");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(path)
        .arg(&target)
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
}

/// One registered loop with an empty state root.
struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        Self::with_rules(label, &private(), &private(), &private())
    }

    fn with_rules(
        label: &str,
        registry: &AccessPolicy,
        row: &AccessPolicy,
        state: &AccessPolicy,
    ) -> Self {
        // The canonical form has no link and no short name in it.
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let path = local_path(&base)
            .expect("local temporary directory")
            .join(format!("requests-helper-{label}-{}", std::process::id()));
        fs::create_dir(&path).expect("fresh fixture");
        let fixture = Self(path);
        make_directory(&fixture.0, "registry", registry);
        make_directory(&fixture.0, "state", state);
        make_file(&fixture.registry(), "fixture.env", row, &fixture.row());
        fixture
    }

    fn registry(&self) -> PathBuf {
        self.0.join("registry")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn row(&self) -> String {
        format!(
            "LOOP_NAME=fixture\nLOOP_SID=fixture\nLOOP_CWD={}\nLOOP_STATE_ROOT={}\nLOOP_BOUNDARY=owner\n",
            self.0.display(),
            self.state().display()
        )
    }

    /// Store a collection in the form that a committed change leaves.
    fn store(&self, collection: &Value, policy: &AccessPolicy) {
        let line = json!({"schema":"superloop-requests-v1","collection":collection});
        make_file(&self.state(), JOURNAL, policy, &format!("{line}\n"));
    }

    fn state_names(&self) -> Vec<String> {
        fs::read_dir(self.state())
            .expect("state listing")
            .map(|entry| {
                let name = entry.expect("entry").file_name();
                name.into_string().expect("text name")
            })
            .collect()
    }

    /// Write a caller context that differs from the registered main session in `changes`.
    fn context(&self, changes: &Value) -> PathBuf {
        let mut context = json!({
            "hook_event_name":"PreToolUse","permission_mode":"default","session_id":"fixture",
            "cwd":self.0,"transcript_path":"C:\\fixture\\main.jsonl","tool_name":"Bash",
            "tool_use_id":"use","tool_input":{"command":"true"}
        });
        for (key, value) in changes.as_object().expect("changed fields") {
            context[key] = value.clone();
        }
        let path = self.0.join("context.json");
        fs::write(&path, context.to_string()).expect("caller context");
        path
    }

    fn invoke(&self, arguments: &[&str], input: &Value) -> Output {
        self.invoke_as(None, arguments, input)
    }

    fn invoke_as(&self, context: Option<&Path>, arguments: &[&str], input: &Value) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_requests-helper"));
        command
            .args(arguments)
            .env("PERMISSION_TRIAGE_LOOP_REGISTRY", self.registry())
            .env_remove("PERMISSION_TRIAGE_REQUEST_CONTEXT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(context) = context {
            command.env("PERMISSION_TRIAGE_REQUEST_CONTEXT", context);
        }
        let mut child = command.spawn().expect("requests helper");
        let written = child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.to_string().as_bytes());
        // A refusal can precede the read of the input.
        if let Err(error) = written {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
        }
        child.wait_with_output().expect("helper output")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn success(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

/// Require status two with one diagnostic object alone, and return its class and detail.
fn refusal(output: &Output) -> (String, String) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let refusal: Value = serde_json::from_slice(&output.stderr).expect("one diagnostic");
    let text = |key: &str| refusal[key].as_str().expect("diagnostic text").to_owned();
    (text("class"), text("detail"))
}

fn door_row(id: &str, kind: &str) -> Value {
    let source = format!("run:{id}");
    serde_json::to_value(request_core::Request::filed(
        id.to_owned(),
        kind.to_owned(),
        json!({"source_id":source,"record":{"id":source}}),
        "worker".to_owned(),
        "run".to_owned(),
        0,
    ))
    .expect("request row")
}

fn allow(id: &str) -> Value {
    json!({"schema":1,"items":[{"id":id,"decision":{"answer":{"outcome":"allow"},"reason":"fixture"}}]})
}

/// A scoped envelope that files one door request and answers it.
fn scoped_triage(id: &str) -> Value {
    json!({
        "schema":1,
        "scope":{"kinds":["door-before-effect"],"operations":["triage"]},
        "preimages":[{"id":id,"token":null}],
        "records":[door_row(id, "door-before-effect")],
        "document":allow(id),"id":null,"pending":false,"now_ns":100,"publication":null
    })
}

/// ´test:integration:windows-requests-helper-evaluates-snapshot-transitions´
#[test]
fn windows_requests_helper_evaluates_snapshot_transitions() {
    let fixture = Fixture::new("snapshot");
    let evaluate = |collection: &Value, action: &str, document: Value, id: Value| {
        fixture.invoke(
            &["--snapshot", action],
            &json!({"schema":1,"collection":collection,"document":document,"id":id,"pending":false,"now_ns":100}),
        )
    };
    let id = "a".repeat(64);
    let original = json!({"schema":1,"revision":0,"requests":[door_row(&id, "door-after-effect")]});
    let listed = success(&evaluate(&original, "list", Value::Null, Value::Null));
    assert_eq!(listed["collection"], original);
    assert_eq!(listed["result"]["requests"][0]["id"], json!(id));

    let marked = success(&evaluate(
        &original,
        "triage",
        json!({"schema":1,"items":[{"id":id,"mark_for_review":true}]}),
        Value::Null,
    ));
    assert_eq!(marked["result"]["marked"], 1);
    let first = success(&evaluate(
        &marked["collection"],
        "review",
        Value::Null,
        json!(id),
    ));
    let latest = success(&evaluate(
        &first["collection"],
        "review",
        Value::Null,
        json!(id),
    ));
    let answer = |reviewed: &Value| {
        let document = json!({
            "schema":1,"id":id,"review_id":reviewed["result"]["review"]["review_id"],
            "decision":{"answer":{"outcome":"allow"},"reason":"reviewed"}
        });
        evaluate(&latest["collection"], "adjudicate", document, Value::Null)
    };
    let _stale_review = refusal(&answer(&first));
    assert_eq!(success(&answer(&latest))["result"]["state"], "adjudicated");
    assert_eq!(fixture.state_names(), [] as [&str; 0]);
}

/// ´test:integration:windows-requests-helper-validates-a-registry-from-its-input´
#[test]
fn windows_requests_helper_validates_a_registry_from_its_input() {
    let fixture = Fixture::new("registry-input");
    let validate = |mode: &str, row: &str| {
        fixture.invoke(
            &["--registry-validate", mode],
            &json!({"fixture.env":row.as_bytes()}),
        )
    };
    let row = fixture.row();
    for mode in ["parse", "deployment"] {
        assert_eq!(
            success(&validate(mode, &row)),
            json!({"schema":1,"entries":[{"name":"fixture","state_root":fixture.state(),"home":null}]})
        );
        for key in ["LOOP_UID", "LOOP_WORKER_UIDS"] {
            let (_, detail) = refusal(&validate(mode, &format!("{row}{key}=3000\n")));
            assert_eq!(
                detail,
                format!("host-unsupported: {key} requires numeric user identities")
            );
        }
        let (_, detail) = refusal(&validate(mode, "LOOP_NAME=fixture\n"));
        assert!(detail.contains("an incomplete row"), "{detail}");
        let twin = row.replace("LOOP_NAME=fixture", "LOOP_NAME=Fixture");
        let (_, detail) = refusal(&fixture.invoke(
            &["--registry-validate", mode],
            &json!({"fixture.env":row.as_bytes(),"twin.env":twin.as_bytes()}),
        ));
        assert!(detail.contains("an incomplete row"), "{detail}");
        let (_, detail) = refusal(&fixture.invoke(
            &["--registry-validate", mode],
            &json!({"fixture.txt":row.as_bytes()}),
        ));
        assert!(detail.contains("incomplete registry entry"), "{detail}");
    }

    let undeclared = row.replace("LOOP_BOUNDARY=owner\n", "");
    success(&validate("parse", &undeclared));
    let (_, detail) = refusal(&validate("deployment", &undeclared));
    assert!(detail.contains("LOOP_BOUNDARY is required"), "{detail}");

    let lock = row.replace("LOOP_BOUNDARY=owner", "LOOP_BOUNDARY=lock");
    success(&validate("parse", &lock));
    let (_, detail) = refusal(&validate("deployment", &lock));
    assert!(
        detail.contains("LOOP_BOUNDARY=lock requires LOOP_HOME"),
        "{detail}"
    );
    let home = fixture.0.with_extension("home");
    let homed = format!("{lock}LOOP_HOME={}\n", home.display());
    assert_eq!(
        success(&validate("deployment", &homed))["entries"][0]["home"],
        json!(home)
    );
}

/// ´test:integration:windows-requests-helper-reads-and-previews-without-a-change´
#[test]
fn windows_requests_helper_reads_and_previews_without_a_change() {
    let fixture = Fixture::new("reads");
    let id = "a".repeat(64);
    let list = ["list", "--loop", "fixture", "--pending"];
    assert_eq!(
        success(&fixture.invoke(&list, &Value::Null))["requests"],
        json!([])
    );
    let preview = success(&fixture.invoke(
        &["--owner-scoped-preview", "triage", "--loop", "fixture"],
        &scoped_triage(&id),
    ));
    assert_eq!(preview["rows"][0]["record"]["state"], "service-pending");
    let verdicts = success(&fixture.invoke(
        &["--owner-audit-verdicts", "--loop", "fixture"],
        &Value::Null,
    ));
    assert_eq!(verdicts, json!({"schema":1,"verdicts":[]}));
    assert_eq!(fixture.state_names(), [] as [&str; 0]);

    fixture.store(
        &json!({"schema":1,"revision":1,"requests":[door_row(&id, "door-before-effect")]}),
        &private(),
    );
    let journal = fs::read(fixture.state().join(JOURNAL)).expect("journal");
    let listed = success(&fixture.invoke(&list, &Value::Null));
    assert_eq!(listed["requests"][0]["id"], json!(id));
    let status = success(&fixture.invoke(&["status", "--loop", "fixture"], &Value::Null));
    assert_eq!(status["counts"][0]["count"], 1);
    let named = success(&fixture.invoke(
        &["--owner-rows", "--loop", "fixture"],
        &json!({"schema":1,"ids":[id, "b".repeat(64)]}),
    ));
    assert_eq!(named["rows"][0]["record"]["id"], json!(id));
    assert_eq!(named["rows"][1]["record"], Value::Null);
    let pending = success(&fixture.invoke(&["--owner-pending", "--loop", "fixture"], &Value::Null));
    assert_eq!(pending["rows"], json!([named["rows"][0]]));
    assert_eq!(fixture.state_names(), [JOURNAL]);
    assert_eq!(
        fs::read(fixture.state().join(JOURNAL)).expect("journal"),
        journal
    );
}

/// ´test:integration:windows-requests-helper-names-undeclared-durability-before-a-change´
#[test]
fn windows_requests_helper_names_undeclared_durability_before_a_change() {
    let fixture = Fixture::new("changes");
    let id = "a".repeat(64);
    let other = "b".repeat(64);
    fixture.store(
        &json!({"schema":1,"revision":1,"requests":[door_row(&id, "door-before-effect")]}),
        &private(),
    );
    let journal = fs::read(fixture.state().join(JOURNAL)).expect("journal");
    let context = fixture.context(&json!({}));
    for (arguments, input) in [
        (&["triage", "--loop", "fixture"][..], allow(&id)),
        (&["review", "--loop", "fixture", &id], Value::Null),
        (
            &["adjudicate", "--loop", "fixture"],
            json!({"schema":1,"id":id,"review_id":"0","decision":{"answer":{"outcome":"allow"},"reason":"fixture"}}),
        ),
        (
            &["--owner-scoped-commit", "triage", "--loop", "fixture"],
            scoped_triage(&other),
        ),
    ] {
        let (class, detail) = refusal(&fixture.invoke_as(Some(&context), arguments, &input));
        assert_eq!(class, "durability-undeclared", "{arguments:?}: {detail}");
        assert_eq!(fixture.state_names(), [JOURNAL], "{arguments:?}");
        assert_eq!(
            fs::read(fixture.state().join(JOURNAL)).expect("journal"),
            journal,
            "{arguments:?}"
        );
    }
}

/// The registered main session gets past the authority check, as the durability test shows.
///
/// ´test:integration:windows-requests-helper-refuses-callers-without-authority´
#[test]
fn windows_requests_helper_refuses_callers_without_authority() {
    let fixture = Fixture::new("callers");
    let triage = |context: Option<&Path>| {
        let output = fixture.invoke_as(
            context,
            &["triage", "--loop", "fixture"],
            &json!({"schema":1,"items":[]}),
        );
        let (_, detail) = refusal(&output);
        assert_eq!(fixture.state_names(), [] as [&str; 0]);
        detail
    };
    for changes in [
        json!({"agent_id":"worker"}),
        json!({"transcript_path":"C:\\fixture\\subagents\\agent-worker.jsonl"}),
        json!({"session_id":"another"}),
        json!({"cwd":"C:\\another"}),
        json!({"cwd":"\\\\server\\share"}),
    ] {
        let detail = triage(Some(&fixture.context(&changes)));
        assert!(
            detail.contains("no registered loop authority"),
            "{changes}: {detail}"
        );
    }
    for (context, expected) in [
        (None, "PERMISSION_TRIAGE_REQUEST_CONTEXT is unset"),
        (Some("context.json"), "caller context path must be absolute"),
        (
            Some(r"\\.\pipe\requests-helper-context"),
            "the path form does not fit the operation",
        ),
        (
            Some(r"\\server.invalid\share\context.json"),
            "the path form does not fit the operation",
        ),
    ] {
        let detail = triage(context.map(Path::new));
        assert!(detail.contains(expected), "{context:?}: {detail}");
    }
}

/// ´test:integration:windows-requests-helper-refuses-wide-rules´
#[test]
fn windows_requests_helper_refuses_wide_rules() {
    let list = ["list", "--loop", "fixture"];
    let (tight, wide) = (private(), readable());
    for (label, rules, object) in [
        ("rule-one", [&wide, &tight, &tight], r"\registry"),
        ("rule-two", [&tight, &wide, &tight], r"\fixture.env"),
        ("rule-three", [&tight, &tight, &wide], r"\state"),
    ] {
        let [registry, row, state] = rules;
        let fixture = Fixture::with_rules(label, registry, row, state);
        let (_, detail) = refusal(&fixture.invoke(&list, &Value::Null));
        assert!(detail.contains(object), "{label}: {detail}");
    }

    let fixture = Fixture::new("wide-journal");
    success(&fixture.invoke(&list, &Value::Null));
    fixture.store(&json!({"schema":1,"revision":1,"requests":[]}), &wide);
    let (_, detail) = refusal(&fixture.invoke(&list, &Value::Null));
    assert!(detail.contains("custody differs"), "{detail}");
}

/// ´test:integration:windows-requests-helper-refuses-junctions´
#[test]
fn windows_requests_helper_refuses_junctions() {
    let list = ["list", "--loop", "fixture"];
    for name in ["registry", "state"] {
        let fixture = Fixture::new(&format!("linked-{name}"));
        success(&fixture.invoke(&list, &Value::Null));
        replace_with_junction(&fixture.0.join(name));
        let (_, detail) = refusal(&fixture.invoke(&list, &Value::Null));
        assert!(
            detail.contains(&format!(r"\{name}")) && detail.contains(LINK),
            "{name}: {detail}"
        );
    }

    // A junction in the place of a second row carries the proof for file links.
    let fixture = Fixture::new("linked-row");
    let row = fixture.registry().join("second.env");
    fs::create_dir(&row).expect("junction target");
    replace_with_junction(&row);
    let (_, detail) = refusal(&fixture.invoke(&list, &Value::Null));
    assert!(
        detail.contains("second.env") && detail.contains(LINK),
        "{detail}"
    );
}

/// Each refused path reaches a context that is accepted under its own path.
///
/// ´test:integration:windows-requests-helper-refuses-redirected-caller-contexts´
#[test]
fn windows_requests_helper_refuses_redirected_caller_contexts() {
    let fixture = Fixture::new("redirected-context");
    let id = "a".repeat(64);
    fixture.store(
        &json!({"schema":1,"revision":1,"requests":[door_row(&id, "door-before-effect")]}),
        &private(),
    );
    let triage = |context: &Path| {
        refusal(&fixture.invoke_as(Some(context), &["triage", "--loop", "fixture"], &allow(&id)))
    };
    let source = fixture.context(&json!({}));
    let directory = fixture.0.join("callers");
    fs::create_dir(&directory).expect("context directory");
    let context = directory.join("context.json");
    fs::copy(&source, &context).expect("caller context");
    let (class, detail) = triage(&context);
    assert_eq!(class, "durability-undeclared", "{detail}");

    let stream = directory.join("context.json:stream");
    fs::write(&stream, fs::read(&source).expect("context bytes")).expect("context stream");
    let (class, detail) = triage(&stream);
    assert_eq!(class, "requests-helper", "{detail}");
    assert!(
        detail.contains("character ':' is excluded from names"),
        "{detail}"
    );

    replace_with_junction(&directory);
    fs::read(&context).expect("context through the junction");
    let (class, detail) = triage(&context);
    assert_eq!(class, "requests-helper", "{detail}");
    assert!(
        detail.contains("callers") && detail.contains(LINK),
        "{detail}"
    );
}
