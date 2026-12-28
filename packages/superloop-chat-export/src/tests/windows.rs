use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::process::Command;

use superloop_cli_common::platform::access::{AccessPolicy, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::Principal;

use super::super::agents::{MAX_META_BYTES, MetaFile, load_agents};
use super::super::folder::{
    Folder, create_apart, create_folders, refusal, staging_name, temporaries_drawn,
};
use super::super::input::{Project, Reached};
use super::super::load::Heads;
use super::super::names::{is_segment, storable};
use super::super::output::{JOURNAL, MANIFEST};
use super::super::owner::journal_claims;
use super::super::registry::{parse_env, project_folders, project_slug};
use super::super::render::{RenderError, source_path};
use super::super::view::read_bodies;
use super::render::{attempt, copy_tree, manifest_at, render};
use super::{discover, fixture_projects, id, paths};

/// The share mode of a holder that lets others read and nothing else.
const SHARE_READ: u32 = 1;
/// The flag a directory opens with.
const BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Makes a junction, the link that needs no privilege.
fn junction(link: &Path, target: &Path) {
    let made = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("junction command");
    assert!(made.status.success(), "{made:?}");
    assert!(link.is_dir(), "an ordinary path follows the junction");
}

/// Holds the directory at `path` so that nobody creates an entry in it.
fn block_writing(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .expect("held directory")
}

fn gamma() -> std::path::PathBuf {
    fixture_projects().join("-home-alpha-dev-gamma")
}

fn record(number: u64) -> String {
    format!(
        r#"{{"type":"user","uuid":"{}","message":{{"content":"hello"}},"timestamp":"2026-01-01T00:00:00Z"}}"#,
        id(number)
    ) + "\n"
}

/// ´test:crate:windows-refuses-a-folder-its-storage-cannot-hold-by-name´
#[test]
fn windows_refuses_a_folder_its_storage_cannot_hold_by_name() {
    let root = tempfile::tempdir().expect("temporary directory");
    let drive = root.path().ancestors().last().expect("drive root");
    let message = "host-unsupported: superloop-chat-export requires a folder below the root of a local NTFS drive";
    for refused in [
        Folder::open(drive).map(drop),
        Project::open(drive, OsStr::new("project")).map(drop),
        create_apart(&root.path().join("plan.jsonl"), &[(drive, "output")]).map(drop),
    ] {
        let error = refused.expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert_eq!(error.to_string(), message);
    }
    let foreign = refusal(&DirError::StorageUnsupported("exFAT".to_owned()));
    assert_eq!(foreign.kind(), ErrorKind::Unsupported);
    assert_eq!(foreign.to_string(), format!("{message}, found exFAT"));
    assert_eq!(fs::read_dir(root.path()).expect("list").count(), 0);
}

/// ´test:crate:a-junction-redirects-no-write´
#[test]
fn a_junction_redirects_no_write() {
    let root = tempfile::tempdir().expect("temporary directory");
    let outside = root.path().join("outside");
    fs::create_dir_all(&outside).expect("outside");
    fs::write(outside.join("index.html"), "outside").expect("outside file");
    let chats = root.path().join("chats");
    fs::create_dir_all(&chats).expect("chats");
    junction(&chats.join("gamma"), &outside);
    let folder = Folder::open(&chats).expect("chats");
    for refused in [
        folder.child("gamma").map(drop),
        Folder::open(&chats.join("gamma")).map(drop),
        folder.write("gamma/index.html", b"redirected"),
        folder.append("gamma/index.html").map(drop),
        folder.remove("gamma/index.html"),
        folder.remove("gamma"),
    ] {
        assert_eq!(
            refused.expect_err("a junction").kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(folder.read("gamma/index.html").expect("no file"), None);
    let output = root.path().join("gamma");
    render(&gamma(), &output, 16_384);
    fs::remove_dir_all(output.join("c2")).expect("clear c2");
    junction(&output.join("c2"), &outside);
    let refused = attempt(&gamma(), &output, 16_384);
    assert!(
        matches!(&refused, Err(RenderError::Foreign(path)) if path == "c2"),
        "{refused:?}"
    );
    // The folders above the output are the operator's: a junction there leads on.
    junction(&root.path().join("above"), &chats);
    fs::create_dir(chats.join("plain")).expect("plain folder");
    Folder::open(&root.path().join("above").join("plain")).expect("below a followed junction");
    assert_eq!(fs::read_dir(&outside).expect("outside").count(), 1);
    assert_eq!(
        fs::read_to_string(outside.join("index.html")).expect("kept"),
        "outside"
    );
}

/// ´test:crate:what-a-windows-run-creates-is-its-users-alone´
#[test]
fn what_a_windows_run_creates_is_its_users_alone() {
    let root = tempfile::tempdir().expect("temporary directory");
    let folder = Folder::open(root.path()).expect("root");
    fs::write(root.path().join("inherited.html"), "old").expect("a file of the folder's rule");
    let child = folder.child("alpha").expect("child");
    child.write("agents/a-01.html", b"page").expect("page");
    drop(child.append("journal.txt").expect("journal"));
    folder
        .write("inherited.html", b"new")
        .expect("replaced file");
    let held = Dir::open_root(root.path()).expect("held root");
    let rule = AccessPolicy::owner_only(Principal::current().expect("user"));
    for file in [
        "alpha/agents/a-01.html",
        "alpha/journal.txt",
        "inherited.html",
    ] {
        let file = held
            .open_file(Path::new(file), Access::Read)
            .expect("created file");
        verify_exact(file.as_handle(), &rule).expect("the user's alone");
    }
    for folder in ["alpha", "alpha/agents"] {
        let folder = held
            .open_dir(Path::new(folder), Access::Read)
            .expect("created folder");
        verify_exact(folder.as_handle(), &rule.clone().for_subtree()).expect("the user's alone");
    }
}

/// ´test:crate:a-missing-windows-output-folder-is-created-as-its-users-alone´
#[test]
fn a_missing_windows_output_folder_is_created_as_its_users_alone() {
    let root = tempfile::tempdir().expect("temporary directory");
    let output = root.path().join("above").join("chats");
    create_folders(&output).expect("both folders");
    fs::write(output.join("kept"), "kept").expect("a file in it");
    create_folders(&output).expect("an existing folder");
    assert_eq!(fs::read_dir(&output).expect("list").count(), 1);
    let held = Dir::open_root(root.path()).expect("held root");
    let rule = AccessPolicy::owner_only(Principal::current().expect("user")).for_subtree();
    for folder in ["above", "above/chats"] {
        let folder = held
            .open_dir(Path::new(folder), Access::Read)
            .expect("created folder");
        verify_exact(folder.as_handle(), &rule).expect("the user's alone");
    }
}

/// ´test:crate:a-refused-windows-output-folder-leaves-nothing-created´
#[test]
fn a_refused_windows_output_folder_leaves_nothing_created() {
    let root = tempfile::tempdir().expect("temporary directory");
    let drive = root.path().ancestors().last().expect("drive root");
    let unplaced = drive.join("superloop-chat-export-absent");
    for (path, reason) in [
        (
            root.path().join("above").join("chats."),
            "name-not-representable: ",
        ),
        (
            root.path().join("above.").join("chats"),
            "name-not-representable: ",
        ),
        (
            root.path().join("above").join("chats:stream"),
            "name-not-representable: ",
        ),
        (
            unplaced.join("chats"),
            "host-unsupported: superloop-chat-export requires an existing folder ",
        ),
    ] {
        let error = create_folders(&path).expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
        assert!(error.to_string().starts_with(reason), "{error}");
    }
    assert!(!unplaced.exists());
    fs::write(root.path().join("file"), "mine").expect("a file");
    create_folders(&root.path().join("file").join("chats")).expect_err("below a file");
    let target = root.path().join("target");
    fs::create_dir(&target).expect("target");
    junction(&root.path().join("dangling"), &target);
    fs::remove_dir(&target).expect("remove the target");
    create_folders(&root.path().join("dangling")).expect_err("a link to nothing");
    assert_eq!(fs::read_dir(root.path()).expect("list").count(), 2);
}

/// ´test:crate:a-failed-windows-write-keeps-the-destination-and-leaves-nothing´
#[test]
fn a_failed_windows_write_keeps_the_destination_and_leaves_nothing() {
    let root = tempfile::tempdir().expect("temporary directory");
    let folder = Folder::open(root.path()).expect("root");
    folder.write("page.html", b"old").expect("first write");
    let holder = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(root.path().join("page.html"))
        .expect("holder");
    let busy = folder.write("page.html", b"new").expect_err("held");
    assert_eq!(busy.kind(), ErrorKind::ResourceBusy, "{busy}");
    drop(holder);
    fs::create_dir(root.path().join("folder")).expect("folder");
    assert!(folder.write("folder", b"new").is_err());
    let named = folder
        .write("page.html:stream", b"new")
        .expect_err("a stream");
    assert_eq!(named.kind(), ErrorKind::Unsupported);
    assert!(
        named.to_string().starts_with("name-not-representable: "),
        "{named}"
    );
    assert_eq!(fs::read_dir(root.path()).expect("list").count(), 2);
    assert_eq!(folder.read("page.html").expect("read"), Some(b"old".into()));
    // Names another process of the same number left are passed over.
    let taken = temporaries_drawn();
    for number in taken..taken + 64 {
        fs::write(root.path().join(staging_name(number)), "left").expect("leftover");
    }
    folder.write("page.html", b"new").expect("a free name");
    assert_eq!(folder.read("page.html").expect("read"), Some(b"new".into()));
    for number in taken..taken + 64 {
        assert_eq!(
            fs::read(root.path().join(staging_name(number))).expect("kept"),
            b"left"
        );
    }
}

/// ´test:crate:a-stopped-windows-run-is-taken-up-from-its-journal´
#[test]
fn a_stopped_windows_run_is_taken_up_from_its_journal() {
    let root = tempfile::tempdir().expect("temporary directory");
    let output = root.path().join("gamma");
    let agents = output.join("agents");
    fs::create_dir_all(&agents).expect("agents folder");
    let blocked = block_writing(&agents);
    let stopped = attempt(&gamma(), &output, 16_384);
    assert!(matches!(stopped, Err(RenderError::Io(_))), "{stopped:?}");
    assert!(output.join("p0001.html").is_file(), "a page written first");
    let journal = output.join(JOURNAL);
    let complete = fs::read(&journal).expect("journal");
    let claimed = journal_claims(&complete).expect("the journal's form");
    assert!(claimed.files.iter().any(|owned| owned.path == "p0001.html"));
    let mut interrupted = complete.clone();
    interrupted.extend_from_slice(&claimed.files[0].sha256.as_bytes()[..20]);
    fs::write(&journal, &interrupted).expect("an append cut before its line feed");
    let again = attempt(&gamma(), &output, 16_384);
    assert!(matches!(again, Err(RenderError::Io(_))), "{again:?}");
    let appended = fs::read(&journal).expect("journal");
    assert!(appended.len() > complete.len() && appended.starts_with(&complete));
    assert!(journal_claims(&appended).is_some_and(|read| read.files.len() > claimed.files.len()));
    let staged = fs::read_dir(&output)
        .expect("output")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".chat-"))
        .count();
    assert_eq!(staged, 0);
    drop(blocked);
    let clean = render(&gamma(), &output, 16_384);
    assert_eq!((clean.files_foreign, clean.files_removed), (0, 0));
    assert!(!journal.exists());
    assert!(output.join("agents/0123456789abcdef0-01.html").is_file());
}

/// ´test:crate:a-foreign-file-is-in-the-way-in-either-case´
#[test]
fn a_foreign_file_is_in_the_way_in_either_case() {
    for (name, needed) in [
        ("INDEX.html", "index.html"),
        ("Chat-Export-Manifest.json", MANIFEST),
        ("C2", "c2"),
    ] {
        let root = tempfile::tempdir().expect("temporary directory");
        let output = root.path().join("gamma");
        fs::create_dir_all(&output).expect("folder");
        fs::write(output.join(name), "mine").expect("foreign file");
        let refused = attempt(&gamma(), &output, 16_384);
        assert!(
            matches!(&refused, Err(RenderError::Foreign(path)) if path == needed),
            "{name}: {refused:?}"
        );
        assert_eq!(fs::read_to_string(output.join(name)).expect("kept"), "mine");
        assert_eq!(fs::read_dir(&output).expect("list").count(), 1, "{name}");
    }
}

/// ´test:crate:a-folder-stored-in-another-case-is-in-the-way´
#[test]
fn a_folder_stored_in_another_case_is_in_the_way() {
    for (name, needed) in [("Agents", "agents"), ("C2", "c2")] {
        let root = tempfile::tempdir().expect("temporary directory");
        let output = root.path().join("gamma");
        fs::create_dir_all(output.join(name)).expect("folder");
        let refused = attempt(&gamma(), &output, 16_384);
        assert!(
            matches!(&refused, Err(RenderError::Foreign(path)) if path == needed),
            "{name}: {refused:?}"
        );
        assert_eq!(fs::read_dir(output.join(name)).expect("list").count(), 0);
        assert_eq!(fs::read_dir(&output).expect("list").count(), 1, "{name}");
    }
}

/// ´test:crate:a-page-renamed-only-in-case-is-not-removed-as-the-earlier-one´
#[test]
fn a_page_renamed_only_in_case_is_not_removed_as_the_earlier_one() {
    let root = tempfile::tempdir().expect("temporary directory");
    let project = root.path().join("project");
    copy_tree(&gamma(), &project);
    let output = root.path().join("gamma");
    render(&project, &output, 16_384);
    assert!(output.join("branches/SESSION-ID-B-01.html").is_file());
    fs::rename(
        project.join("SESSION-ID-B.jsonl"),
        project.join("session-id-b.jsonl"),
    )
    .expect("another case");
    let after = render(&project, &output, 16_384);
    assert_eq!((after.files_removed, after.files_foreign), (0, 0));
    assert!(
        manifest_at(&output)
            .files
            .iter()
            .any(|owned| owned.path == "branches/session-id-b-01.html")
    );
    assert!(output.join("branches/session-id-b-01.html").is_file());
    let unchanged = render(&project, &output, 16_384);
    assert_eq!((unchanged.files_written, unchanged.files_removed), (0, 0));
}

/// ´test:crate:transcripts-whose-pages-would-share-or-lose-their-name-are-left-unread´
#[test]
fn transcripts_whose_pages_would_share_or_lose_their_name_are_left_unread() {
    let root = tempfile::tempdir().expect("temporary directory");
    let project = root.path().join("project");
    for session in ["SESSION-A", "SESSION-B"] {
        fs::create_dir_all(project.join(session).join("subagents")).expect("agents' folder");
    }
    let first = project.join("SESSION-A").join("subagents/agent-x.jsonl");
    let again = project.join("SESSION-B").join("subagents/agent-X.jsonl");
    fs::write(&first, record(1)).expect("agent");
    fs::write(&again, record(2)).expect("agent of the same id but for case");
    // The verbatim form reaches a name the ordinary form reads as a device.
    let device = "nul.a.jsonl";
    let verbatim = project.canonicalize().expect("resolved").join(device);
    fs::write(verbatim, record(3)).expect("session");
    let source = discover(&project);
    assert_eq!(paths(&source.agents), std::slice::from_ref(&first));
    assert_eq!(source.repeated, [(again, first)]);
    assert_eq!(source.sessions.len(), 0);
    assert_eq!(source.ignored, [project.join(device)]);
    for name in ["nul", "aux.x", "alpha."] {
        assert!(is_segment(name), "the grammar alone admits {name}");
        let refused = storable(name).expect_err("no folder name").to_string();
        assert!(refused.starts_with("name-not-representable: "), "{refused}");
    }
    storable("console").expect("an ordinary name");
}

/// ´test:crate:junctions-in-the-input-tree-are-left-unread-and-counted´
#[test]
fn junctions_in_the_input_tree_are_left_unread_and_counted() {
    let root = tempfile::tempdir().expect("temporary directory");
    let elsewhere = root.path().join("elsewhere");
    fs::create_dir_all(elsewhere.join("subagents")).expect("another project's agents");
    fs::write(elsewhere.join("subagents/agent-x.jsonl"), record(9)).expect("its agent");
    let project = root.path().join("project");
    fs::create_dir_all(project.join("SESSION-ID")).expect("session folder");
    fs::create_dir_all(project.join("SESSION-B/subagents")).expect("agents' folder");
    fs::write(project.join("SESSION-ID.jsonl"), record(1)).expect("session");
    for link in [
        project.join("LINKED.jsonl"),
        project.join("SESSION-L"),
        project
            .join("SESSION-B")
            .join("subagents")
            .join("agent-y.jsonl"),
    ] {
        junction(&link, &elsewhere);
    }
    junction(
        &project.join("SESSION-ID").join("subagents"),
        &elsewhere.join("subagents"),
    );
    let source = discover(&project);
    assert_eq!(paths(&source.sessions), [project.join("SESSION-ID.jsonl")]);
    assert_eq!(source.agents.len(), 0);
    assert_eq!(
        source.skipped,
        [
            project.join("LINKED.jsonl"),
            project.join("SESSION-L"),
            project.join("SESSION-B/subagents/agent-y.jsonl"),
            project.join("SESSION-ID/subagents"),
        ]
    );
    let heads = Heads::load(&source).expect("load");
    assert_eq!((heads.files.len(), heads.report().skipped), (1, 4));
    fs::remove_file(project.join("SESSION-ID.jsonl")).expect("remove");
    junction(&project.join("SESSION-ID.jsonl"), &elsewhere);
    let heads = Heads::load(&source).expect("load");
    assert_eq!(heads.files.len(), 0);
    assert_eq!(
        heads.skipped.last(),
        Some(&project.join("SESSION-ID.jsonl"))
    );
    junction(&root.path().join("linked-project"), &project);
    assert!(matches!(
        Project::open(root.path(), OsStr::new("linked-project")),
        Ok(Reached::Refused)
    ));
    assert!(matches!(
        Project::open(root.path(), OsStr::new("absent")),
        Ok(Reached::Absent)
    ));
    // The projects folder itself is the operator's and is followed.
    junction(&root.path().join("projects"), root.path());
    assert!(matches!(
        Project::open(&root.path().join("projects"), OsStr::new("project")),
        Ok(Reached::Found(_))
    ));
}

/// ´test:crate:a-transcript-replaced-after-its-scan-is-refused-by-its-file-number´
#[test]
fn a_transcript_replaced_after_its_scan_is_refused_by_its_file_number() {
    let root = tempfile::tempdir().expect("temporary directory");
    let project = root.path().join("project");
    fs::create_dir_all(&project).expect("project");
    let session = project.join("SESSION-ID.jsonl");
    fs::write(&session, record(1) + &record(2)).expect("session");
    let source = discover(&project);
    let changed = |heads: &Heads| {
        read_bodies(heads, &[0], 64)
            .expect_err("not the file scanned")
            .kind()
    };
    let heads = Heads::load(&source).expect("load");
    assert_eq!(
        read_bodies(&heads, &[0, 1], 64).expect("read").values.len(),
        2
    );
    let fresh = project.join("fresh");
    fs::write(&fresh, fs::read(&session).expect("bytes")).expect("the same bytes");
    fs::rename(&fresh, &session).expect("another file at the name");
    assert_eq!(changed(&heads), ErrorKind::InvalidData);
    let heads = Heads::load(&source).expect("load again");
    assert_eq!(read_bodies(&heads, &[1], 64).expect("read").values.len(), 1);
    fs::write(&session, record(1)).expect("cut short in place");
    assert_eq!(changed(&heads), ErrorKind::InvalidData);
    let heads = Heads::load(&source).expect("load again");
    fs::remove_file(&session).expect("remove");
    junction(&session, root.path());
    assert_eq!(changed(&heads), ErrorKind::InvalidData);
}

/// ´test:crate:a-windows-agent-meta-file-is-read-only-as-a-bounded-regular-file´
#[test]
fn a_windows_agent_meta_file_is_read_only_as_a_bounded_regular_file() {
    let root = tempfile::tempdir().expect("temporary directory");
    let project = root.path().join("project");
    let subagents = project.join("SESSION-ID").join("subagents");
    fs::create_dir_all(&subagents).expect("subagents");
    for (number, name) in (0x910_u64..).zip(["absent", "folder", "large", "linked", "regular"]) {
        fs::write(
            subagents.join(format!("agent-{name}.jsonl")),
            record(number),
        )
        .expect("thread");
    }
    let at = |name: &str| subagents.join(format!("agent-{name}.meta.json"));
    let meta = r#"{"agentType":"general-purpose","toolUseId":"TOOL-A"}"#;
    fs::write(at("regular"), meta).expect("meta");
    fs::create_dir(at("folder")).expect("a folder at the meta name");
    let padding = usize::try_from(MAX_META_BYTES).expect("limit") + 1 - meta.len();
    fs::write(at("large"), format!("{meta}{}", " ".repeat(padding))).expect("large meta");
    junction(&at("linked"), root.path());
    let (agents, _) = load_agents(&discover(&project).agents).expect("agents");
    let found: BTreeMap<&str, MetaFile> = agents
        .iter()
        .map(|agent| (agent.id.as_str(), agent.meta_file))
        .collect();
    assert_eq!(
        found,
        BTreeMap::from([
            ("absent", MetaFile::Absent),
            ("folder", MetaFile::Skipped),
            ("large", MetaFile::Skipped),
            ("linked", MetaFile::Skipped),
            ("regular", MetaFile::Read),
        ])
    );
}

/// ´test:crate:the-windows-plan-dump-is-created-in-the-folder-it-checked´
#[test]
fn the_windows_plan_dump_is_created_in_the_folder_it_checked() {
    let root = tempfile::tempdir().expect("temporary directory");
    let (projects, chats, elsewhere) = (
        root.path().join("projects"),
        root.path().join("chats"),
        root.path().join("elsewhere"),
    );
    for folder in [projects.join("deep"), chats.join("sub"), elsewhere.clone()] {
        fs::create_dir_all(folder).expect("folder");
    }
    // The tree is named through a junction, so only its identity finds it.
    junction(&root.path().join("named"), &projects);
    let named = root.path().join("named");
    let absent = root.path().join("absent");
    let apart = [
        (named.as_path(), "projects"),
        (chats.as_path(), "output"),
        (absent.as_path(), "absent"),
    ];
    let dump = elsewhere.join("plan.jsonl");
    create_apart(&dump, &apart).expect("a folder apart from both");
    assert!(dump.is_file());
    let exists = create_apart(&dump, &apart).expect_err("an existing file");
    assert_eq!(exists.kind(), ErrorKind::AlreadyExists);
    junction(&root.path().join("link"), &projects.join("deep"));
    let refused = |path: &Path, role: &str| {
        let error = create_apart(path, &apart).expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains(role), "{error}");
    };
    refused(&root.path().join("link").join("plan.jsonl"), "projects");
    refused(&root.path().join("PROJECTS").join("plan.jsonl"), "projects");
    refused(&chats.join("sub").join("..").join("plan.jsonl"), "output");
    refused(&chats.join("plan.jsonl"), "output");
    junction(&elsewhere.join("linked.jsonl"), &projects.join("deep"));
    assert!(create_apart(&elsewhere.join("linked.jsonl"), &apart).is_err());
    let stream = create_apart(&elsewhere.join("plan.jsonl:stream"), &apart);
    assert_eq!(stream.expect_err("a stream").kind(), ErrorKind::Unsupported);
    assert_eq!(
        fs::read_dir(projects.join("deep")).expect("deep").count(),
        0
    );
    assert_eq!(fs::read_dir(&chats).expect("chats").count(), 1);
}

/// ´test:crate:a-windows-working-directory-gives-the-harness-folder-name´
#[test]
fn a_windows_working_directory_gives_the_harness_folder_name() {
    let values = parse_env("LOOP_NAME=alpha\r\nLOOP_CWD=\"D:\\dev\\al.pha\"\r\n");
    let cwd = values.get("LOOP_CWD").expect("working directory");
    assert_eq!(cwd, r"D:\dev\al.pha");
    assert_eq!(project_slug(cwd), "D--dev-al-pha");
    assert_eq!(project_slug("D:/dev/al.pha"), "D--dev-al-pha");
}

/// ´test:crate:windows-project-folders-match-in-either-case´
#[test]
fn windows_project_folders_match_in_either_case() {
    let projects = tempfile::tempdir().expect("temporary directory");
    for name in [
        "d--dev-alpha",
        "d--dev-alpha--claude-worktrees-Topic",
        "d--dev-alpha--claude-worktrees-nested--claude-worktrees-next",
        "d--dev-alphabet",
    ] {
        fs::create_dir(projects.path().join(name)).expect("project folder");
    }
    let registered = [
        "D--dev-alpha".to_owned(),
        "D--dev-alpha--claude-worktrees-nested".to_owned(),
    ];
    assert_eq!(
        project_folders(projects.path(), &registered[0], &registered).expect("folders"),
        ["D--dev-alpha", "d--dev-alpha--claude-worktrees-Topic"]
    );
    assert_eq!(
        project_folders(projects.path(), &registered[1], &registered).expect("folders"),
        [
            "D--dev-alpha--claude-worktrees-nested",
            "d--dev-alpha--claude-worktrees-nested--claude-worktrees-next"
        ]
    );
}

/// ´test:crate:a-windows-source-path-is-recorded-with-forward-slashes´
#[test]
fn a_windows_source_path_is_recorded_with_forward_slashes() {
    assert_eq!(
        source_path(Path::new(
            r"D--dev-alpha\SESSION-ID\subagents\agent-a.jsonl"
        )),
        "D--dev-alpha/SESSION-ID/subagents/agent-a.jsonl"
    );
}
