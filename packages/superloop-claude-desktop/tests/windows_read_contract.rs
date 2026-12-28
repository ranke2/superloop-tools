//! End-to-end tests of root selection and read-only reports on Windows.
//!
//! The synthetic state and the expected reports follow `tests/fixture.py`.
#![cfg(windows)]

use serde_json::{Value, json};
use std::fs::{self, FileTimes, OpenOptions};
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

/// Run the built binary with `root` as profile and working directory, another
/// folder as `HOME` and no inherited desktop variable.
fn run(root: &Path, variables: &[(&str, &Path)], arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_superloop-claude-desktop"));
    for name in [
        "CCD_LEVELDB_DIR",
        "CCD_SESSIONS_ROOT",
        "CCD_SESSIONS_REGISTRY",
    ] {
        command.env_remove(name);
    }
    command
        .args(arguments)
        .current_dir(root)
        .env("HOME", root.join("unread-home"))
        .env("USERPROFILE", root)
        .envs(variables.iter().copied())
        .output()
        .expect("run client")
}

fn assert_failed(output: Output, diagnostic: &str) {
    failed_report(output, diagnostic);
}

/// Assert a refusal and return the report that precedes it.
fn failed_report(output: Output, diagnostic: &str) -> String {
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 diagnostic"),
        format!("CCD-FAILED {diagnostic}\n")
    );
    body(output.stdout)
}

/// Assert success with `status` and return the report.
fn report(output: Output, status: i32) -> String {
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert_eq!(output.stderr, b"");
    body(output.stdout)
}

/// Drop the closing line, whose number differs between runs.
fn body(stdout: Vec<u8>) -> String {
    let text = String::from_utf8(stdout).expect("UTF-8 report");
    assert!(!text.contains("private-"), "{text}");
    let (body, duration) = text.split_once("CCD-DURATION-MS ").expect("duration line");
    assert_eq!(duration.lines().count(), 1, "{text}");
    body.to_owned()
}

/// The Unix default folder exists here, so a derived root would not refuse.
/// ´test:integration:windows-missing-application-root-names-the-option´
#[test]
fn windows_missing_application_root_names_the_option() {
    let root = tempfile::tempdir().expect("fixture root");
    fs::create_dir_all(root.path().join(".config/Claude/claude-code-sessions"))
        .expect("Unix default folder");
    for command in ["sync-groups", "merge-sessions"] {
        for option in [&[][..], &["--dry-run"]] {
            assert_failed(
                run(root.path(), &[], &[&[command], option].concat()),
                &format!("host-unsupported: {command} requires --leveldb-dir or CCD_LEVELDB_DIR"),
            );
            assert_failed(
                run(
                    root.path(),
                    &[],
                    &[&[command, "--leveldb-dir", "leveldb"], option].concat(),
                ),
                &format!(
                    "host-unsupported: {command} requires --sessions-root or CCD_SESSIONS_ROOT"
                ),
            );
        }
    }
}

/// ´test:integration:windows-proc-root-refuses-by-name´
#[test]
fn windows_proc_root_refuses_by_name() {
    let root = tempfile::tempdir().expect("fixture root");
    for command in ["sync-groups", "merge-sessions"] {
        assert_failed(
            run(
                root.path(),
                &[],
                &["--fixture-root", ".", "--proc-root", "proc", command],
            ),
            "host-unsupported: --proc-root requires procfs",
        );
    }
}

/// ´test:integration:windows-absent-state-is-empty-and-stays-absent´
#[test]
fn windows_absent_state_is_empty_and_stays_absent() {
    let root = tempfile::tempdir().expect("fixture root");
    for options in [&["--check"][..], &["--dry-run"], &[]] {
        let arguments = [&["--fixture-root", ".", "merge-sessions"], options].concat();
        let output = run(root.path(), &[], &arguments);
        assert_eq!(output.status.code(), Some(0), "{arguments:?}");
        let report = String::from_utf8(output.stdout).expect("UTF-8 report");
        assert!(
            report.starts_with("CCD_SESSIONS_IN_SYNC stores=0 pending=0\nCCD-DURATION-MS "),
            "{arguments:?}: {report}"
        );
    }
    assert_failed(
        run(
            root.path(),
            &[],
            &["--fixture-root", ".", "sync-groups", "--dry-run"],
        ),
        "no WAL",
    );
    assert_eq!(fs::read_dir(root.path()).expect("fixture root").count(), 0);
}

/// One folder holds a store and the other is absent, so the count shows which root
/// was selected.
/// ´test:integration:windows-options-precede-fixture-and-fixture-precedes-variables´
#[test]
fn windows_options_precede_fixture_and_fixture_precedes_variables() {
    let root = tempfile::tempdir().expect("fixture root");
    let present = root.path().join("present");
    write(&present.join("a/org/local_one.json"), b"{}");
    let variables = [
        ("CCD_LEVELDB_DIR", present.as_path()),
        ("CCD_SESSIONS_ROOT", present.as_path()),
    ];
    let check = ["merge-sessions", "--check"];
    let one = "CCD_SESSIONS_IN_SYNC stores=1 pending=0\n";
    assert_eq!(report(run(root.path(), &variables, &check), 0), one);

    let fixture = [&["--fixture-root", "absent"], &check[..]].concat();
    assert_eq!(
        report(run(root.path(), &variables, &fixture), 0),
        "CCD_SESSIONS_IN_SYNC stores=0 pending=0\n"
    );

    let explicit = [&["--sessions-root", "present"], &fixture[..]].concat();
    assert_eq!(report(run(root.path(), &[], &explicit), 0), one);

    // A lone store needs no comparison, and the present lock file refuses all the same.
    write(&present.join("LOCK"), b"");
    assert_failed(
        run(root.path(), &variables, &check),
        &lock_probe("merge-sessions"),
    );
}

/// The host shortens `present.` to its neighbour, which would report an empty state.
/// ´test:integration:windows-redirected-session-root-name-is-refused´
#[test]
fn windows_redirected_session_root_name_is_refused() {
    let root = tempfile::tempdir().expect("fixture root");
    fs::create_dir(root.path().join("present")).expect("neighbouring folder");
    let refusal = "name-not-representable: the name ends in a space or a dot";
    let check = ["--fixture-root", ".", "merge-sessions", "--check"];
    let option = [&["--sessions-root", "present."], &check[..]].concat();
    assert_failed(run(root.path(), &[], &option), refusal);

    let variables = [
        ("CCD_LEVELDB_DIR", Path::new("leveldb")),
        ("CCD_SESSIONS_ROOT", Path::new("present.")),
    ];
    assert_failed(run(root.path(), &variables, &check[2..]), refusal);
}

/// A followed junction would report the empty state of its target.
/// ´test:integration:windows-junction-as-session-root-is-refused-as-a-link´
#[test]
fn windows_junction_as_session_root_is_refused_as_a_link() {
    let root = tempfile::tempdir().expect("fixture root");
    fs::create_dir(root.path().join("target")).expect("junction target");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J", "junction", "target"])
        .current_dir(root.path())
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
    for sessions in ["junction", "junction\\below"] {
        assert_failed(
            run(
                root.path(),
                &[],
                &[
                    "--fixture-root",
                    ".",
                    "--sessions-root",
                    sessions,
                    "merge-sessions",
                    "--check",
                ],
            ),
            "component \"junction\" is a link or another reparse point",
        );
    }
}

fn lock_probe(command: &str) -> String {
    format!("host-unsupported: {command} requires a measured application-lock probe")
}

fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().expect("parent folder")).expect("fixture folder");
    fs::write(path, bytes).expect("fixture file");
}

/// List every object below `root` with its bytes. This changes access times.
fn objects(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut found = vec![(root.to_path_buf(), None)];
    let mut next = 0;
    while let Some((path, _)) = found.get(next).cloned() {
        next += 1;
        if !path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(path).expect("fixture folder") {
            let path = entry.expect("fixture entry").path();
            let bytes = path.is_file().then(|| fs::read(&path).expect("bytes"));
            found.push((path, bytes));
        }
    }
    found.sort();
    found
}

/// Set one time of a file or folder through a handle that permits nothing else.
fn set_times(path: &Path, times: FileTimes) {
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .expect("attribute handle")
        .set_times(times)
        .expect("file times");
}

fn accessed(path: &Path) -> SystemTime {
    let metadata = fs::metadata(path).expect("metadata");
    metadata.accessed().expect("access time")
}

/// Run the client and assert that it changed no byte, no write time and no access
/// time below `root`.
///
/// Every access time is far in the past before the run, because the host does not
/// record a second access that follows shortly.
fn run_unchanged(root: &Path, arguments: &[&str]) -> Output {
    let before = objects(root);
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    for (path, _) in &before {
        set_times(path, FileTimes::new().set_accessed(past));
    }
    let written = || -> Vec<_> {
        before
            .iter()
            .map(|(path, _)| fs::metadata(path).expect("metadata").modified().ok())
            .collect()
    };
    let expected = written();
    let output = run(root, &[], arguments);
    for (path, _) in &before {
        assert_eq!(accessed(path), past, "{arguments:?}: {}", path.display());
    }
    assert_eq!(written(), expected, "{arguments:?}");
    assert_eq!(objects(root), before, "{arguments:?}");
    // The comparison counts only on a host where these plain reads updated the times.
    for (path, _) in &before {
        if accessed(path) == past {
            writeln!(
                std::io::stderr(),
                "not measurable on this host: reading {} does not update its access time",
                path.display()
            )
            .expect("diagnostic");
        }
    }
    output
}

const SESSIONS: &str = "application/claude-code-sessions";
const LEVELDB: &str = "application/Local Storage/leveldb";

/// Build two stores with one session each and the transcripts of both.
fn two_stores(root: &Path) -> [PathBuf; 2] {
    let stores = ["a", "b"].map(|account| root.join(SESSIONS).join(account).join("org"));
    let first = json!({"cliSessionId": "first", "lastActivityAt": 10, "title": "private-title"});
    let second = json!({"cliSessionId": "second", "lastActivityAt": 20});
    write_json(&stores[0].join("local_one.json"), &first);
    write_json(&stores[1].join("local_two.json"), &second);
    for name in ["first", "second"] {
        let transcript = root.join("projects/project").join(format!("{name}.jsonl"));
        write(&transcript, b"private-transcript\n");
    }
    stores
}

fn write_json(path: &Path, value: &Value) {
    write(path, value.to_string().as_bytes());
}

fn set_modified(path: &Path, seconds: u64) {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    set_times(path, FileTimes::new().set_modified(time));
}

/// The four roots as options, spelled with the folders of the fixture.
const EXPLICIT: [&str; 8] = [
    "--leveldb-dir",
    LEVELDB,
    "--sessions-root",
    SESSIONS,
    "--sessions-registry",
    "registry",
    "--projects-root",
    "projects",
];

/// ´test:integration:windows-session-reports-match-unix-and-leave-access-times´
#[test]
fn windows_session_reports_match_unix_and_leave_access_times() {
    let root = tempfile::tempdir().expect("fixture root");
    let root = root.path();
    let [a, b] = two_stores(root);
    let merge = |options: &[&str]| {
        run_unchanged(
            root,
            &[&["--fixture-root", ".", "merge-sessions"], options].concat(),
        )
    };
    let counts = "stores=2 union=2 changed=2 held=0 forks=0 orphans=0 app_running=false live=0\n";
    let lines = format!(
        "{}: new 20\n{}: new 10\n",
        a.join("local_two.json").display(),
        b.join("local_one.json").display()
    )
    .replace('/', "\\");
    assert_eq!(
        report(merge(&["--dry-run"]), 0),
        format!("{counts}{lines}CCD_SESSIONS_DRY_RUN\n")
    );
    let explicit = [&EXPLICIT[..], &["merge-sessions", "--check"]].concat();
    assert_eq!(
        report(run_unchanged(root, &explicit), 1),
        format!("{counts}CCD_SESSIONS_DIVERGED stores=2 union=2 pending=2\n")
    );
    for options in [&[][..], &["--allow-live"], &["--prefer-successor"]] {
        assert_eq!(
            failed_report(merge(options), &lock_probe("merge-sessions")),
            format!("{counts}{lines}")
        );
    }

    let active = root.join("registry/active.json");
    let record =
        json!({"entrypoint": "claude-desktop", "pid": std::process::id(), "sessionId": "first"});
    write_json(&active, &record);
    let held = report(merge(&["--dry-run"]), 0);
    assert!(
        held.contains(" changed=1 held=1 ") && held.contains(" live=1\n"),
        "{held}"
    );
    fs::remove_file(&active).expect("ended session");

    fs::copy(a.join("local_one.json"), b.join("local_one.json")).expect("first copy");
    fs::copy(b.join("local_two.json"), a.join("local_two.json")).expect("second copy");
    let counts = counts.replace("changed=2", "changed=0");
    assert_eq!(
        report(merge(&["--check"]), 0),
        format!("{counts}CCD_SESSIONS_IN_SYNC stores=2 union=2 pending=0\n")
    );
    assert_eq!(
        report(merge(&[]), 0),
        format!("{counts}CCD_SESSIONS_IN_SYNC pending=0\n")
    );
}

/// ´test:integration:windows-session-edits-forks-and-damage-report-as-on-unix´
#[test]
fn windows_session_edits_forks_and_damage_report_as_on_unix() {
    let root = tempfile::tempdir().expect("fixture root");
    let root = root.path();
    let [a, b] = two_stores(root).map(|store| store.join("local_one.json"));
    let merge = |options: &[&str]| {
        run_unchanged(
            root,
            &[&["--fixture-root", ".", "merge-sessions"], options].concat(),
        )
    };
    let assert_line =
        |text: &str, line: &str| assert!(text.lines().any(|l| l.ends_with(line)), "{text}");

    let mut data = json!({"cliSessionId": "first", "lastActivityAt": 10});
    write_json(&a, &data);
    set_modified(&a, 1);
    data["isArchived"] = Value::from(true);
    write_json(&b, &data);
    set_modified(&b, 2);
    assert_line(
        &report(merge(&["--dry-run"]), 0),
        "local_one.json: archived",
    );
    set_modified(&a, 3);
    assert_line(
        &report(merge(&["--dry-run"]), 0),
        "local_one.json: unarchived",
    );
    data["isPinned"] = Value::from(true);
    write_json(&a, &data);
    set_modified(&a, 4);
    assert_line(
        &report(merge(&["--dry-run"]), 0),
        "local_one.json: metadata rewritten 4000000000 ns since 1970-01-01T00:00:00Z",
    );
    data["lastActivityAt"] = Value::from(11);
    write_json(&b, &data);
    set_modified(&b, 2);
    assert_line(&report(merge(&["--dry-run"]), 0), "local_one.json: was 10");

    write_json(&a, &json!({"cliSessionId": "old", "lastActivityAt": 100}));
    write_json(
        &b,
        &json!({"cliSessionId": "new", "priorCliSessionIds": ["old"], "lastActivityAt": 50}),
    );
    assert_line(
        &report(merge(&["--dry-run"]), 4),
        "CCD_SESSIONS_FORK forks=1",
    );
    assert_line(
        &report(merge(&["--prefer-successor", "--dry-run"]), 0),
        "local_one.json: transcript old -> new, was 100",
    );

    write(&a, b"not JSON");
    let damaged = merge(&["--check"]);
    assert_eq!(damaged.status.code(), Some(2));
    assert!(damaged.stderr.starts_with(b"CCD-FAILED "), "{damaged:?}");
    assert_eq!(body(damaged.stdout), "");
}

/// The masked CRC-32C of a log record or table block.
fn checksum(bytes: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 * (crc & 1));
        }
    }
    (!crc)
        .rotate_right(15)
        .wrapping_add(0xa282_ead8)
        .to_le_bytes()
}

/// A length in the storage's variable form.
fn var(mut number: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while number >= 128 {
        bytes.push(number.to_le_bytes()[0] | 128);
        number >>= 7;
    }
    bytes.push(number.to_le_bytes()[0]);
    bytes
}

/// A write-ahead log with one batch, cut into fragments at the block limits.
fn wal(sequence: u64, entries: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
    const PAYLOAD: usize = 32768 - 7;
    let mut batch = sequence.to_le_bytes().to_vec();
    let count = u32::try_from(entries.len()).expect("small batch");
    batch.extend(count.to_le_bytes());
    for (key, value) in entries {
        batch.push(1);
        batch.extend(
            [
                var(key.len()),
                key.to_vec(),
                var(value.len()),
                value.clone(),
            ]
            .concat(),
        );
    }
    let last = batch.chunks(PAYLOAD).len() - 1;
    let mut log = Vec::new();
    for (index, piece) in batch.chunks(PAYLOAD).enumerate() {
        let kind = match (index == 0, index == last) {
            (true, true) => 1,
            (true, false) => 2,
            (false, false) => 3,
            (false, true) => 4,
        };
        log.extend(checksum(&[&[kind], piece].concat()));
        log.extend(u16::try_from(piece.len()).expect("fragment").to_le_bytes());
        log.push(kind);
        log.extend(piece);
    }
    log
}

/// A table with one entry in a data block that is one Snappy literal.
fn table(key: &[u8], sequence: u64, value: &[u8]) -> Vec<u8> {
    let row = |key: &[u8], value: &[u8]| {
        let restarts = [0, 0, 0, 0, 1, 0, 0, 0];
        [
            &var(0)[..],
            &var(key.len()),
            &var(value.len()),
            key,
            value,
            &restarts,
        ]
        .concat()
    };
    let close = |mut block: Vec<u8>, compressed: u8| {
        block.push(compressed);
        block.extend(checksum(&block));
        block
    };
    let internal = [key, &((sequence << 8) | 1).to_le_bytes()].concat();
    let raw = row(&internal, value);
    let literal = u32::try_from(raw.len() - 1).expect("small block");
    let packed = [
        &var(raw.len())[..],
        &[63 << 2],
        &literal.to_le_bytes(),
        &raw,
    ]
    .concat();
    let index = row(b"z", &[var(0), var(packed.len())].concat());
    let packed_end = packed.len() + 5;
    let mut handles = [var(0), var(0), var(packed_end), var(index.len())].concat();
    handles.resize(40, 0);
    let magic = [0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb];
    [close(packed, 1), close(index, 0), handles, magic.to_vec()].concat()
}

const STORE: &[u8] = b"_https://claude.ai\0\x01dframe-store";
const MIRROR: &[u8] = b"_https://claude.ai\0\x01LSS-persisted.dframe-group-scopes";

/// The application's one-byte form of a value; the fixture's text is ASCII.
fn narrow(value: &Value) -> Vec<u8> {
    [&[1], value.to_string().as_bytes()].concat()
}

/// The application's two-byte form of a value.
fn wide(value: &Value) -> Vec<u8> {
    let text = value.to_string();
    std::iter::once(0)
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect()
}

/// ´test:integration:windows-group-reports-match-unix-and-leave-access-times´
#[test]
fn windows_group_reports_match_unix_and_leave_access_times() {
    let root = tempfile::tempdir().expect("fixture root");
    let root = root.path();
    two_stores(root);
    let database = root.join(LEVELDB);
    let log = database.join("000002.log");
    let sync = |options: &[&str]| {
        run_unchanged(
            root,
            &[&["--fixture-root", ".", "sync-groups"], options].concat(),
        )
    };
    let groups = json!([{"id": "g", "name": "private-group"}]);
    let scope = json!({
        "groups": groups,
        "assignments": {"chat:local_one": "g", "chat:local_missing": "g"},
        "order": {"g": ["chat:local_one", "chat:local_missing"]},
    });
    let store = json!({
        "state": {"customGroupsByScope": {"a/org": scope}},
        "padding": "x".repeat(35000),
    });
    let mirror = wide(&json!({"value": {}, "timestamp": 0}));
    let counts = "scopes=2 groups=1 assignments=1 dropped=1 changed=2\n";
    let preview = format!("{counts}CCD_GROUPS_DRY_RUN\n");

    // The compacted store has the newer sequence, and the log holds the mirror only.
    let compacted = database.join("000001.ldb");
    write(&compacted, &table(STORE, 50, &narrow(&store)));
    write(&log, &wal(2, &[(MIRROR, mirror.clone())]));
    assert_eq!(report(sync(&["--dry-run"]), 0), preview);
    let explicit = [&EXPLICIT[..], &["sync-groups", "--dry-run", "--migrate"]].concat();
    assert_eq!(report(run_unchanged(root, &explicit), 0), preview);
    for options in [&[][..], &["--migrate"]] {
        assert_eq!(
            failed_report(sync(options), &lock_probe("sync-groups")),
            counts
        );
    }

    // The fragmented log alone holds both values.
    fs::remove_file(&compacted).expect("compacted store");
    let mut bytes = wal(51, &[(STORE, wide(&store)), (MIRROR, mirror)]);
    assert!(bytes.len() > 2 * 32768, "fragmented log");
    write(&log, &bytes);
    assert_eq!(report(sync(&["--dry-run"]), 0), preview);

    bytes[0] ^= 1;
    write(&log, &bytes);
    assert_eq!(
        failed_report(sync(&["--dry-run"]), "LevelDB checksum mismatch"),
        ""
    );

    let merged = json!({
        "groups": groups,
        "assignments": {"chat:local_one": "g"},
        "order": {"g": ["chat:local_one"]},
    });
    let equal = json!({"state": {"customGroupsByScope": {"a/org": merged, "b/org": merged}}});
    write(&log, &wal(1, &[(STORE, narrow(&equal))]));
    assert_eq!(
        report(sync(&[]), 0),
        "scopes=2 groups=1 assignments=1 dropped=0 changed=0\nCCD_GROUPS_IN_SYNC\n"
    );
}
