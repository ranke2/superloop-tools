//! The programs of these tests are bare image headers, so the answers of the probes are
//! given instead of started. Two tests start a program of the host, one of them as a copy.

use std::cell::RefCell;

use super::*;
use crate::held::holds;
use crate::pinned::fixtures::{
    file, folder, image, junction, open_to_stranger, private, shared, system_program,
};

/// The traits of a 64-bit program that is no library.
const PROGRAM: u16 = 0x0022;
const BOTH: &str = "vendor_hosts = { codex = [], claude = [] }\nretention = \"keep\"\n";

fn program(name: &str) -> Vec<u8> {
    [&image(MACHINE, PROGRAM), name.as_bytes()].concat()
}

/// A home with one registered loop, the vendor programs and the programs of the host.
struct Fixture {
    root: tempfile::TempDir,
    request: BuildRequest,
}

impl Fixture {
    fn new(settings: &str) -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let home = root.path();
        let loops = home.join(r".config\loops");
        fs::create_dir_all(&loops).expect("configuration");
        file(
            &loops,
            "registry.toml",
            &private(),
            b"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }]\n",
        );
        let configuration = folder(&loops, "alpha", &private());
        file(
            &configuration,
            "workers.toml",
            &private(),
            settings.as_bytes(),
        );
        let search = folder(home, "bin", &private());
        for name in BASE_PROGRAMS {
            file(&search, &format!("{name}.exe"), &private(), &program(name));
        }
        let vendor = folder(home, "vendor", &private());
        let place = |name: &str| file(&vendor, name, &private(), &program(name));
        let pin = |name: &str| hex_digest(&program(name));
        let words = [
            "alpha".into(),
            "--codex-bin".into(),
            place("codex-1.exe").display().to_string(),
            "--codex-host-bin".into(),
            place("host-1.exe").display().to_string(),
            "--codex-version".into(),
            "1.2.3".into(),
            "--codex-sha256".into(),
            pin("codex-1.exe"),
            "--codex-host-sha256".into(),
            pin("host-1.exe"),
            "--codex-source".into(),
            "https://vendor.example/codex".into(),
            "--claude-bin".into(),
            place("claude-1.exe").display().to_string(),
            "--claude-version".into(),
            "4.5.6".into(),
            "--claude-sha256".into(),
            pin("claude-1.exe"),
            "--claude-source".into(),
            "https://vendor.example/claude".into(),
        ];
        let request = BuildRequest::parse(&words).expect("request");
        Self { root, request }
    }

    fn home(&self) -> &Path {
        self.root.path()
    }

    fn search(&self) -> OsString {
        // The first folder is absent unless a test makes it.
        std::env::join_paths(["linked", "bin"].map(|name| self.home().join(name)))
            .expect("search path")
    }

    fn configuration(&self, name: &str) -> PathBuf {
        self.home().join(r".config\loops\alpha").join(name)
    }

    fn state(&self) -> PathBuf {
        state_path(self.home(), "alpha")
    }

    fn folders(&self) -> Vec<OsString> {
        fs::read_dir(self.state().join(FOLDERS))
            .expect("tool folders")
            .map(|entry| entry.expect("entry").file_name())
            .collect()
    }

    fn build(&self) -> Result<Value, LaneError> {
        build(self.home(), &self.request, &self.search(), answer)
    }

    fn preview(&mut self) -> Result<Value, LaneError> {
        self.request.dry_run = true;
        let result = build(
            self.home(),
            &self.request,
            &self.search(),
            |program, _, _| panic!("a dry run started {}", program.display()),
        );
        self.request.dry_run = false;
        result
    }

    /// A refused build leaves the settings, and neither a report nor a folder.
    fn assert_refused(&self, kind: &str, part: &str) {
        let before = fs::read(self.configuration("workers.toml")).expect("settings");
        let error = self.build().expect_err(part);
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert!(error.detail.contains(part), "{error}");
        assert_eq!(
            fs::read(self.configuration("workers.toml")).expect("settings"),
            before
        );
        assert!(!self.configuration("image-build.json").exists());
        assert!(!self.state().join(FOLDERS).exists());
    }
}

/// What the pinned programs would say.
fn answer(program: &Path, arguments: &[&str], _: &'static str) -> Result<String, LaneError> {
    let options = |options: &[&str]| {
        options
            .iter()
            .fold(String::new(), |text, option| format!("{text}  {option}\n"))
    };
    let name = program.file_name().and_then(OsStr::to_str).expect("name");
    Ok(match (name, arguments) {
        (CODEX_FILE, ["--version"]) => "codex-cli 1.2.3\r\n".into(),
        (CODEX_FILE, ["exec", "--help"]) => options(&CODEX_EXEC_OPTIONS),
        (CODEX_HOST_FILE, ["--help"]) => "usage\n".into(),
        (CLAUDE_FILE, ["--version"]) => "4.5.6 (Claude Code)\n".into(),
        (CLAUDE_FILE, ["--help"]) => {
            options(&CLAUDE_EXEC_OPTIONS) + "stream-json bypassPermissions acceptEdits plan\n"
        }
        call => {
            return Err(LaneError::operation(
                "unexpected-start",
                format!("{call:?}"),
            ));
        }
    })
}

/// ´test:unit:windows-tool-folder-holds-the-pinned-programs-and-its-report´
#[test]
fn windows_tool_folder_holds_the_pinned_programs_and_its_report() {
    let fixture = Fixture::new(BOTH);
    let started = RefCell::new(Vec::new());
    let result = build(
        fixture.home(),
        &fixture.request,
        &fixture.search(),
        |program, arguments, name| {
            assert!(
                fs::OpenOptions::new().write(true).open(program).is_err(),
                "a started copy must be held"
            );
            started.borrow_mut().push(name);
            answer(program, arguments, name)
        },
    )
    .expect("built folder");
    assert_eq!(
        started.into_inner(),
        [
            "codex-version",
            "codex-exec-help",
            "codex-host-help",
            "claude-version",
            "claude-exec-help"
        ]
    );
    assert_eq!(result["action"], "build");
    assert_eq!(result["changed"], true);

    // The listing is spelled out here, so that a changed form of the digest is seen.
    let listing = [
        (CLAUDE_FILE, "claude-1.exe"),
        (CODEX_HOST_FILE, "host-1.exe"),
        (CODEX_FILE, "codex-1.exe"),
    ];
    let mut lines = listing.map(|(copy, source)| {
        let bytes = program(source);
        format!("{copy} {} {}\n", bytes.len(), hex_digest(&bytes))
    });
    lines.sort();
    let digest = hex_digest(lines.concat().as_bytes());
    assert_eq!(result["image_digest"], format!("sha256:{digest}"));
    assert_eq!(fixture.folders(), [digest.as_str()]);
    let copies = fixture.state().join(FOLDERS).join(&digest);
    for (copy, source) in listing {
        assert_eq!(
            fs::read(copies.join(copy)).expect("copy"),
            program(source),
            "{copy}"
        );
    }

    let settings = Settings::read(&fixture.configuration("workers.toml")).expect("settings");
    assert_eq!(settings.image_digest, Some(format!("sha256:{digest}")));
    for (vendor, copy) in [("codex", CODEX_FILE), ("claude", CLAUDE_FILE)] {
        assert_eq!(
            settings.backend_argv[vendor],
            [copies.join(copy).display().to_string()]
        );
    }
    assert_eq!(settings.retention, "keep");

    let report = read_report(fixture.home(), &fixture.configuration("image-build.json"))
        .expect("private report")
        .expect("report");
    assert_eq!(report["image_kind"], "tool-folder");
    assert_eq!(report["image_digest"], result["image_digest"]);
    assert_eq!(report["codex_version"], "1.2.3");
    let bases = report["base_programs"].as_array().expect("base programs");
    for (base, name) in bases.iter().zip(BASE_PROGRAMS) {
        assert_eq!(base["name"], name);
        assert_eq!(base["sha256"], hex_digest(&program(name)));
    }
    assert_eq!(bases.len(), BASE_PROGRAMS.len());
}

/// ´test:unit:windows-tool-folder-build-repeats-without-a-change´
#[test]
fn windows_tool_folder_build_repeats_without_a_change() {
    let fixture = Fixture::new(BOTH);
    let first = fixture.build().expect("first build");
    let content = || {
        ["workers.toml", "image-build.json"]
            .map(|name| fs::read(fixture.configuration(name)).expect(name))
    };
    let before = content();
    let second = fixture.build().expect("second build");
    assert_eq!(second["action"], "reuse");
    assert_eq!(second["changed"], false);
    assert_eq!(second["image_digest"], first["image_digest"]);
    assert_eq!(second["old_image_digest"], first["image_digest"]);
    assert_eq!(content(), before);
    assert_eq!(fixture.folders().len(), 1);
}

/// One refusal is what a single attempt meets, so the second shows the wait.
///
/// ´test:unit:windows-tool-folder-build-waits-for-its-held-records´
#[test]
fn windows_tool_folder_build_waits_for_its_held_records() {
    let mut fixture = Fixture::new(BOTH);
    fixture.build().expect("first build");
    for (source, name) in [("one", "image-build.json"), ("two", "workers.toml")] {
        let host = program(source);
        fixture.request.codex_host_sha256 = hex_digest(&host);
        fixture.request.codex_host_bin = file(
            &fixture.home().join("vendor"),
            &format!("{source}.exe"),
            &private(),
            &host,
        );
        let path = fixture.configuration(name);
        let before = fs::read(&path).expect(name);
        holds::hold(&path, holds::Until::Refused(2));
        let result = fixture.build().expect("build after the hold");
        assert!(!holds::holding(), "{name}");
        assert_eq!(result["build_report_written"], true);
        assert_ne!(fs::read(&path).expect(name), before);
    }
}

/// ´test:unit:windows-tool-folder-refuses-a-changed-copy´
#[test]
fn windows_tool_folder_refuses_a_changed_copy() {
    let changes: [fn(&Path); 4] = [
        |path| {
            let mut bytes = program("codex-1.exe");
            *bytes.last_mut().expect("content") ^= 1;
            fs::write(path.join(CODEX_FILE), bytes).expect("changed copy");
        },
        |path| {
            file(path, "extra.dll", &private(), b"library");
        },
        |path| fs::remove_file(path.join(CLAUDE_FILE)).expect("removed copy"),
        |path| open_to_stranger(&path.join(CODEX_FILE)),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let fixture = Fixture::new(BOTH);
        let built = fixture.build().expect("first build");
        change(Path::new(built["tool_folder"].as_str().expect("folder")));
        let error = fixture.build().expect_err("changed folder");
        assert_eq!(
            (error.status, error.kind),
            (2, "tool-folder"),
            "{index}: {error}"
        );
        assert!(
            error
                .detail
                .ends_with("remove this folder and repeat the command"),
            "{index}: {error}"
        );
    }
}

/// ´test:unit:windows-tool-folder-refuses-anything-but-a-pinned-program´
#[test]
fn windows_tool_folder_refuses_anything_but_a_pinned_program() {
    for (bytes, part) in [
        (b"@echo off\r\n".to_vec(), "no executable image"),
        (
            image(0x014C, PROGRAM),
            "no program image for this processor",
        ),
        // A library is no executable image, whatever its processor.
        (image(MACHINE, 0x2022), "no executable image"),
    ] {
        // The pin matches, so only the kind of the file can refuse it.
        let mut fixture = Fixture::new(BOTH);
        fixture.request.codex_sha256 = hex_digest(&bytes);
        fs::write(&fixture.request.codex_bin, &bytes).expect("other program");
        fixture.assert_refused("build-input", part);
    }
    for name in ["codex.cmd", "codex.bat"] {
        let mut fixture = Fixture::new(BOTH);
        let bytes = program("codex-1.exe");
        fixture.request.codex_bin = file(&fixture.home().join("vendor"), name, &private(), &bytes);
        fixture.assert_refused("build-input", "is not an .exe program");
    }
    let mut fixture = Fixture::new(BOTH);
    fixture.request.codex_host_sha256 = hex_digest(b"another program");
    fixture.assert_refused("build-input", "codex-code-mode-host program sha256 differs");
    let mut fixture = Fixture::new(BOTH);
    fixture.request.claude = None;
    fixture.assert_refused("build-input", "--claude-bin");
    let fixture = Fixture::new("");
    fixture.assert_refused("missing-setting", "no vendor");
}

/// ´test:unit:windows-tool-folder-names-a-missing-base-program´
#[test]
fn windows_tool_folder_names_a_missing_base_program() {
    let fixture = Fixture::new(BOTH);
    fs::remove_file(fixture.home().join(r"bin\python.exe")).expect("removed program");
    // A script of that name is no program file.
    file(
        &fixture.home().join("bin"),
        "python.cmd",
        &private(),
        b"@echo off\r\n",
    );
    fixture.assert_refused("host-unsupported", "build requires python.exe");

    let fixture = Fixture::new(BOTH);
    open_to_stranger(&fixture.home().join(r"bin\git.exe"));
    fixture.assert_refused("base-program", "git.exe");
}

/// ´test:unit:windows-tool-folder-names-the-programs-it-passes-over´
#[test]
fn windows_tool_folder_names_the_programs_it_passes_over() {
    let mut fixture = Fixture::new(BOTH);
    let other = folder(fixture.home(), "other", &private());
    file(&other, "git.exe", &private(), &program("other git"));
    junction(&fixture.home().join("linked"), &other);
    let passed = fixture.home().join(r"linked\git.exe").display().to_string();

    let preview = fixture.preview().expect("preview");
    let git = &preview["base_programs"][0];
    assert_eq!(git["sha256"], hex_digest(&program("git")));
    assert_eq!(git["passed_over"].as_array().map(Vec::len), Some(1));
    assert_eq!(git["passed_over"][0]["path"], passed);
    let reason = git["passed_over"][0]["reason"].as_str().expect("reason");
    assert!(reason.contains("is a link"), "{reason}");
    // The linked folder holds no other program, so nothing was passed over for it.
    assert_eq!(preview["base_programs"][1]["passed_over"], json!([]));

    fs::remove_file(fixture.home().join(r"bin\git.exe")).expect("removed program");
    fixture.assert_refused("host-unsupported", &format!("passed over {passed}: "));
}

/// ´test:unit:windows-tool-folder-build-refuses-another-program-during-an-installation´
#[test]
fn windows_tool_folder_build_refuses_another_program_during_an_installation() {
    let mut fixture = Fixture::new(BOTH);
    let image = fixture.preview().expect("preview")["image_digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    let configuration = fixture.home().join(r".config\loops\alpha");
    let other = format!("sha256:{}", hex_digest(b"another folder"));
    let record = |phase: &str, image: &str| {
        json!({
            "schema": 2, "platform": "windows", "loop": "alpha", "phase": phase,
            "image_digest": image, "tools_commit": "0", "source_fingerprint": hex_digest(b""),
            "template_dir": r"C:\fixture", "proxy_bin": r"C:\proxy.exe",
            "proxy_sha256": hex_digest(b"proxy"),
        })
        .to_string()
    };
    for (bytes, reason) in [
        (String::from("{}"), "install-generation.json"),
        (record("preparing", &other), "an unfinished installation"),
    ] {
        let path = file(
            &configuration,
            "install-generation.json",
            &private(),
            bytes.as_bytes(),
        );
        assert_eq!(
            fixture.preview().expect_err("preview").kind,
            "install-generation"
        );
        fixture.assert_refused("install-generation", reason);
        assert!(!fixture.home().join(".local").exists());
        fs::remove_file(path).expect("removed record");
    }
    for bytes in [record("preparing", &image), record("complete", &other)] {
        let path = file(
            &configuration,
            "install-generation.json",
            &private(),
            bytes.as_bytes(),
        );
        fixture.build().expect("build beside this installation");
        fs::remove_file(path).expect("removed record");
    }
}

/// ´test:unit:windows-tool-folder-names-an-insufficient-identity´
#[test]
fn windows_tool_folder_names_an_insufficient_identity() {
    let error = identity_refusal(&IdentityError::StrengthInsufficient {
        command: "build".to_owned(),
        accepted: vec![Strength::Owner],
        actual: Strength::Container,
    });
    assert_eq!(
        (error.status, error.line().as_str()),
        (
            2,
            "identity-strength-insufficient: build accepts [Owner], found Container"
        )
    );
}

/// ´test:unit:windows-tool-folder-preview-creates-nothing´
#[test]
fn windows_tool_folder_preview_creates_nothing() {
    let mut fixture = Fixture::new(BOTH);
    let preview = fixture.preview().expect("preview");
    assert_eq!(preview["action"], "build");
    assert_eq!(preview["children"].as_array().map(Vec::len), Some(5));
    assert_eq!(
        preview["would_write_settings"],
        json!(["backend_argv.codex", "backend_argv.claude", "image_digest"])
    );
    assert!(!fixture.home().join(".local").exists());
    assert!(!fixture.configuration("image-build.json").exists());
    assert!(!fixture.configuration(CONFIG_LOCK).exists());

    let built = fixture.build().expect("build");
    assert_eq!(built["image_digest"], preview["image_digest"]);
    let preview = fixture.preview().expect("second preview");
    assert_eq!(preview["action"], "reuse");
    assert_eq!(preview["would_write_settings"], json!([]));
}

/// ´test:unit:windows-tool-folder-build-refuses-a-held-configuration´
#[test]
fn windows_tool_folder_build_refuses_a_held_configuration() {
    let mut fixture = Fixture::new(BOTH);
    let held = lock_configuration(&fixture.configuration("workers.toml"), false).expect("lock");
    assert!(held.is_some());
    fixture.assert_refused("install-busy", "alpha");
    let error = fixture.preview().expect_err("held configuration");
    assert_eq!(error.kind, "install-busy");
    drop(held);
    fixture.build().expect("released configuration");
}

/// ´test:unit:windows-tool-folder-probes-decide-before-report-and-settings´
#[test]
fn windows_tool_folder_probes_decide_before_report_and_settings() {
    for (file, first, wrong, kind) in [
        (CODEX_FILE, "--version", "codex-cli 1.2.4\n", "build-input"),
        (CODEX_FILE, "exec", "--json\n", "codex-exec-help"),
        (CODEX_HOST_FILE, "--help", "", "codex-host-help"),
        (CLAUDE_FILE, "--version", "4.5.6\n", "build-input"),
        (CLAUDE_FILE, "--help", "--print\n", "claude-exec-help"),
    ] {
        let fixture = Fixture::new(BOTH);
        let error = build(
            fixture.home(),
            &fixture.request,
            &fixture.search(),
            |program, arguments, name| {
                if program.ends_with(file) && arguments[0] == first {
                    Ok(wrong.into())
                } else {
                    answer(program, arguments, name)
                }
            },
        )
        .expect_err(first);
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert!(!fixture.configuration("image-build.json").exists());
        assert_eq!(
            fs::read_to_string(fixture.configuration("workers.toml")).expect("settings"),
            BOTH
        );
    }
}

/// ´test:unit:windows-tool-folder-build-keeps-foreign-settings-and-reports´
#[test]
fn windows_tool_folder_build_keeps_foreign_settings_and_reports() {
    let foreign = Fixture::new("backend_argv = { claude = ['C:\\fixture\\other.exe'] }\n");
    foreign.assert_refused("backend-program", "other.exe");

    // The source of this build is replaced by its copy, and its arguments stay.
    let fixture = Fixture::new(BOTH);
    let claude = &fixture.request.claude.as_ref().expect("claude").bin;
    fs::write(
        fixture.configuration("workers.toml"),
        format!(
            "backend_argv = {{ claude = ['{}', '--verbose'] }}\n",
            claude.display()
        ),
    )
    .expect("settings");
    let built = fixture.build().expect("build");
    let settings = Settings::read(&fixture.configuration("workers.toml")).expect("settings");
    let copy = Path::new(built["tool_folder"].as_str().expect("folder")).join(CLAUDE_FILE);
    assert_eq!(
        settings.backend_argv["claude"],
        [copy.display().to_string(), "--verbose".into()]
    );
    assert!(!settings.configures("codex"));
    assert!(built.get("codex_sha256").is_none());

    let report = fixture.configuration("image-build.json");
    fs::write(&report, br#"{"schema":1,"image_digest":"sha256:0"}"#).expect("image report");
    let error = fixture.build().expect_err("report of an image");
    assert_eq!((error.status, error.kind), (2, "build-report"));
    fs::remove_file(&report).expect("removed report");
    file(
        report.parent().expect("folder"),
        "image-build.json",
        &shared(),
        b"{}",
    );
    let error = fixture.build().expect_err("shared report");
    assert_eq!(error.kind, "protected-file");
}

/// ´test:unit:windows-tool-folder-build-removes-an-interrupted-one´
#[test]
fn windows_tool_folder_build_removes_an_interrupted_one() {
    let fixture = Fixture::new(BOTH);
    drop(prepare_state(fixture.home(), "alpha").expect("state folder"));
    let root = folder(&fixture.state(), FOLDERS, &private().for_subtree());
    let staged = folder(&root, "staged-earlier", &private());
    file(&staged, CODEX_FILE, &private(), b"half");
    let built = fixture.build().expect("build");
    let digest = built["image_digest"].as_str().expect("digest");
    assert_eq!(fixture.folders(), [digest.trim_start_matches("sha256:")]);
}

/// ´test:unit:windows-tool-folder-starts-a-held-copy´
#[test]
fn windows_tool_folder_starts_a_held_copy() {
    let home = tempfile::tempdir().expect("home");
    let bytes = fs::read(system_program("cmd.exe")).expect("system program");
    let sha256 = hex_digest(&bytes);
    let tools = [Tool {
        file: CODEX_FILE,
        bytes,
        sha256,
    }];
    let root = Dir::open_root_with(home.path(), Access::Write).expect("held home");
    publish_tools(&root, home.path(), "digest", &tools, "attempt").expect("published copy");
    let copies = home.path().join("digest");
    let write = || {
        fs::OpenOptions::new()
            .write(true)
            .open(copies.join(CODEX_FILE))
    };
    let writer = write().expect("writer before the hold");
    let error = hold_tools(&copies, &tools).err().expect("open writer");
    assert_eq!(error.kind, "tool-folder");
    drop(writer);
    let held = hold_tools(&copies, &tools)
        .expect("checked copy")
        .expect("folder");
    write().expect_err("writer during the hold");
    let output = start(
        home.path(),
        &copies.join(CODEX_FILE),
        &["/D", "/C", "echo", "started"],
        "fixture",
    )
    .expect("started copy");
    assert_eq!(output.trim_end(), "started");
    drop(held);
}

/// ´test:unit:windows-tool-folder-start-reports-output-and-failure´
#[test]
fn windows_tool_folder_start_reports_output_and_failure() {
    let home = tempfile::tempdir().expect("home");
    let shell = system_program("cmd.exe");
    let listing = start(home.path(), &shell, &["/D", "/C", "set"], "fixture")
        .expect("environment")
        .to_ascii_uppercase();
    assert!(
        listing.contains(&format!("USERPROFILE={}", home.path().display()).to_ascii_uppercase()),
        "{listing}"
    );
    assert!(!listing.contains("CARGO_"), "{listing}");
    let error = start(home.path(), &shell, &["/D", "/C", "exit", "7"], "fixture")
        .expect_err("failing program");
    assert_eq!((error.status, error.kind), (1, "fixture"));
}
