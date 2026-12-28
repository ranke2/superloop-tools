//! Subprocess contract of the published stand-in program.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use superloop_test_support::stand_in::{Case, StandIn};

const PROGRAM: &str = env!("CARGO_BIN_EXE_superloop-test-stand-in");

/// ´test:integration:stand-in-answers-by-name-and-records-its-calls´
#[test]
fn stand_in_answers_by_name_and_records_its_calls() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let record = directory.path().join("calls.log");
    let stand_in = StandIn {
        record: Some(record.clone()),
        cases: vec![Case {
            arguments: vec!["-o".to_owned(), "BatchMode=yes".to_owned()],
            more_arguments: true,
            read_stdin: true,
            delay_ms: 50,
            stdout: b"reply\n\xff".to_vec(),
            stderr: b"notice\n".to_vec(),
            status: 37,
        }],
    };
    stand_in
        .publish(Path::new(PROGRAM), directory.path(), "remote-shell")
        .expect("publish stand-in");

    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let search = std::env::join_paths(
        std::iter::once(directory.path().to_owned()).chain(std::env::split_paths(&inherited)),
    )
    .expect("search path");
    let started = Instant::now();
    let mut child = Command::new("remote-shell")
        .args(["-o", "BatchMode=yes", "alpha", "two words\n"])
        .env("PATH", search)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start stand-in by name");
    child
        .stdin
        .take()
        .expect("stand-in input")
        .write_all(b"letter\n")
        .expect("send input");
    let output = child.wait_with_output().expect("stand-in output");
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert_eq!(output.status.code(), Some(37));
    assert_eq!(output.stdout, b"reply\n\xff");
    assert_eq!(output.stderr, b"notice\n");
    assert_eq!(
        std::fs::read_to_string(&record).expect("record"),
        "CALL\t-o\tBatchMode=yes\talpha\ttwo words\\n\nSTDIN\tletter\\n\nEXIT\t37\n"
    );
}

/// ´test:integration:stand-in-refuses-an-unexpected-call-by-name´
#[test]
fn stand_in_refuses_an_unexpected_call_by_name() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let program = StandIn::default()
        .publish(Path::new(PROGRAM), directory.path(), "builder")
        .expect("publish stand-in");
    let output = Command::new(&program)
        .arg("build")
        .output()
        .expect("start stand-in");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"");
    assert_eq!(
        String::from_utf8(output.stderr).expect("refusal text"),
        "superloop-test-stand-in: no case matches: CALL\tbuild\n"
    );

    let accepting = StandIn {
        cases: vec![Case {
            arguments: vec!["build".to_owned()],
            ..Case::default()
        }],
        ..StandIn::default()
    };
    accepting.replace_table(&program).expect("replace table");
    assert!(
        Command::new(&program)
            .arg("build")
            .status()
            .expect("start stand-in again")
            .success()
    );
}

/// ´test:integration:stand-in-reports-its-version-only-under-its-own-name´
#[test]
fn stand_in_reports_its_version_only_under_its_own_name() {
    let own = Command::new(PROGRAM)
        .arg("--version")
        .output()
        .expect("start built stand-in");
    assert_eq!(own.status.code(), Some(0));
    assert_eq!(own.stdout, b"");
    assert_eq!(
        String::from_utf8(own.stderr).expect("version record"),
        concat!(
            r#"{"schema":1,"command":"superloop-test-stand-in","kind":"version","#,
            r#""message":"version requested","fields":{"type":"version","#,
            r#""version":"superloop-test-stand-in "#,
            env!("CARGO_PKG_VERSION"),
            "\"}}\n"
        )
    );

    let directory = tempfile::tempdir().expect("fixture directory");
    let program = StandIn {
        cases: vec![Case {
            arguments: vec!["--version".to_owned()],
            stdout: b"builder 9\n".to_vec(),
            ..Case::default()
        }],
        ..StandIn::default()
    }
    .publish(Path::new(PROGRAM), directory.path(), "builder")
    .expect("publish stand-in");
    let replaced = Command::new(&program)
        .arg("--version")
        .output()
        .expect("start published stand-in");
    assert_eq!(replaced.status.code(), Some(0));
    assert_eq!(replaced.stdout, b"builder 9\n");
    assert_eq!(replaced.stderr, b"");
}
