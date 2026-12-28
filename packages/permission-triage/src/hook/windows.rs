//! Windows siblings of the hook's identity checks and of the scope of local words.
//!
//! A nesting proof names a unit of processes in place of a parent. A local word is judged by the
//! path that Git Bash and the host make of it: `/c/x` and `C:/x` name one file, other rooted words
//! lie outside every drive, and letter case, streams and trailing dots do not make another file.
//! Words for a remote host keep their POSIX meaning.
//!
//! A shell command gets the stricter answer wherever its backslashes are uncertain. The shared
//! projection reads a word with a backslash also as text that a further shell would read, so
//! `'C:\work'` counts as the drive-relative `C:work` too and belongs to the estate. `C:/work`,
//! `/c/work` and a relative `'src\file'` stay inside the checkout in every reading.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use execute_command::checks::ScopeWord;
use execute_command::posix;
use loop_home::allocations::{Allocations, allocations_path};
use superloop_cli_common::platform::process::{
    ProcessStamp, ProcessState, process_identity, windows_directory,
};
use superloop_cli_common::platform::{NameRefusal, validate_component};

use super::{
    NestingGuard, ScopeContext, estate_operation, parse_nesting_token, permission_settings_path,
    protected_name, scope_path_views,
};
use crate::model::unit_name;
use crate::role::{
    ESTATE_LOOP_VARIABLE, ESTATE_UID_VARIABLE, LOOP_REGISTRY_VARIABLE, Registry, RegistryError,
    effective_uid, is_beneath, load_registry_with_estate_loop, load_registry_with_estate_uid,
    local_path, may_be_beneath, worker_role,
};

pub(super) const NESTING_GUARD_FAILURE: &str = "infrastructure-failure: nesting guard failed: host-unsupported: permission-triage-hook requires the program path of another process and its own membership in a unit that this process created; no policy judgment was made";

/// The refusal of the tool that runs a `PowerShell` command.
pub(super) const UNCHECKED_POWERSHELL: &str =
    "host-unsupported: permission-triage-hook requires a check of PowerShell commands";

/// Verify the optional nesting proof from process identities and the unit that the proof names.
///
/// The host layer reads neither the program of another process nor who created a named unit; its
/// answer about membership alone is no evidence. Both readers refuse, so every supplied proof fails.
#[must_use]
pub fn verify_nesting_guard(value: Option<&OsStr>) -> NestingGuard {
    verify_nesting_guard_with(
        value,
        process_identity,
        |_pid| Err(io::ErrorKind::Unsupported.into()),
        |_unit| Err(io::ErrorKind::Unsupported.into()),
        env::current_exe,
    )
}

/// Every part is required: the named process lives with the stamp of the proof and runs this
/// program, and this process belongs to the unit that the proof names.
///
/// The three parts do not show who created the unit. Another process of the same account can read
/// identifier and stamp, create the name first and join it. A host reader for `belongs_to_unit`
/// must therefore also establish that the named process created that unit; membership alone does
/// not verify a proof.
fn verify_nesting_guard_with(
    value: Option<&OsStr>,
    read_identity: impl Fn(u32) -> ProcessState,
    read_image: impl Fn(u32) -> io::Result<PathBuf>,
    belongs_to_unit: impl Fn(&str) -> io::Result<bool>,
    current_exe: impl Fn() -> io::Result<PathBuf>,
) -> NestingGuard {
    let Some(value) = value else {
        return NestingGuard::Absent;
    };
    let verified = parse_nesting_token(value).is_some_and(|(pid, start_time)| {
        let named = ProcessState::Live(ProcessStamp::from_raw(start_time));
        belongs_to_unit(&unit_name(&format!("{pid}:{start_time}"))).unwrap_or(false)
            && read_image(pid)
                .ok()
                .zip(current_exe().ok())
                .is_some_and(|(starter, current)| starter == current)
            // Observed last: the identifier still names the process whose program was read.
            && read_identity(pid) == named
    });
    if verified {
        NestingGuard::Verified
    } else {
        NestingGuard::Failed
    }
}

/// Load the configured registry with the estate's declaration by loop name. A declared uid is
/// refused.
pub(super) fn load_caller_registry() -> Result<Option<Registry>, RegistryError> {
    load_registry_with_estate_uid(None, env::var_os(ESTATE_UID_VARIABLE))?;
    load_registry_with_estate_loop(
        env::var_os(LOOP_REGISTRY_VARIABLE),
        env::var_os(ESTATE_LOOP_VARIABLE),
    )
}

/// Require that the registry copies the owner's ledger. A confined caller cannot read the ledger;
/// its role follows from its marker alone.
pub(super) fn validate_allocation_snapshot(registry: &Registry) -> Result<(), &'static str> {
    let identity = effective_uid().map_err(|_error| "allocation snapshot identity failed")?;
    if worker_role(registry, identity).is_some() {
        return Ok(());
    }
    let home = env::home_dir().ok_or("allocation snapshot has no owner home")?;
    validate_ledger(registry, &allocations_path(&home))
}

fn validate_ledger(registry: &Registry, path: &Path) -> Result<(), &'static str> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if registry
                .entries()
                .iter()
                .all(|entry| entry.workers().is_empty() && entry.allocation_digest().is_none())
            {
                return Ok(());
            }
        }
        Err(_error) => return Err("allocation snapshot ledger unavailable"),
        Ok(_metadata) => {}
    }
    let (allocations, source) = Allocations::read_with_source(path)
        .map_err(|_error| "allocation snapshot ledger unavailable")?;
    if copies_ledger(registry, &allocations, &source) {
        Ok(())
    } else {
        Err("allocation snapshot stale")
    }
}

fn copies_ledger(registry: &Registry, allocations: &Allocations, source: &str) -> bool {
    let digest = crate::rubric::sha256_digest(source.as_bytes());
    registry.entries().iter().all(|entry| {
        let expected = allocations
            .get(entry.name())
            .map(|allocation| allocation.workers.iter().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        entry.allocation_digest() == Some(digest.as_str())
            && entry.workers().iter().collect::<BTreeSet<_>>() == expected
    })
}

/// The path that a word names on the remote host, so that host path logic reads the same
/// components: a double separator starts no share, and a backslash belongs to its name.
pub(super) fn remote_path(value: &str) -> Cow<'_, Path> {
    let plain = value.replace('\\', "\u{f05c}");
    if !posix::is_absolute(&plain) {
        return Cow::Owned(plain.into());
    }
    let rest = plain.trim_start_matches('/');
    Cow::Owned(format!("/{rest}").into())
}

/// Whether the projection may lack a separator that Bash hands to the program.
///
/// In double quotes Bash keeps a backslash before every character except `$`, a backtick, a double
/// quote, a backslash and a line end; the projection drops it there. Before a line end Bash drops
/// both and the projection keeps the line end, which splits a `..` as well. Nested shells quote
/// again, so the decoded words count too. A double quote anywhere beside such a backslash suffices,
/// which also refuses commands whose backslash stands outside the quotes.
pub(super) fn may_lose_separator(command: &str, words: &[ScopeWord]) -> bool {
    let decoded = words
        .iter()
        .map(|word| word.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    [command, &decoded]
        .iter()
        .any(|text| text.contains('"') && keeps_backslash(text))
}

/// Whether a backslash stands before a character for which Bash and the projection differ.
fn keeps_backslash(text: &str) -> bool {
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character == '\\' && !matches!(characters.next(), Some('$' | '`' | '"' | '\\')) {
            return true;
        }
    }
    false
}

/// Whether a local word has the separator that only this host knows.
pub(super) fn has_host_separator(word: &ScopeWord) -> bool {
    !word.remote && word.text.contains('\\')
}

/// The parts of one word that can be operand paths.
///
/// The colon of a drive letter separates nothing, so what follows it is no path of its own. A
/// longer name before a colon stays a separate part, as in `host:/path`.
pub(super) fn scope_word_views(word: &ScopeWord) -> Vec<&str> {
    let views = scope_path_views(&word.text);
    if word.remote {
        return views;
    }
    let is_view = |text: &str| views.iter().any(|view| view.len() == text.len());
    let follows_drive = |view: &str| {
        let start = word.text.len() - view.len();
        view.starts_with(['/', '\\'])
            && [2, 6].iter().any(|prefix| {
                start
                    .checked_sub(*prefix)
                    .and_then(|start| word.text.get(start..))
                    .is_some_and(|path| is_view(path) && drive_tail(path).is_some())
            })
    };
    views
        .iter()
        .copied()
        .filter(|view| !follows_drive(view))
        .collect()
}

/// What follows the drive of `X:` or `\\?\X:`, with the drive letter.
fn drive_tail(path: &str) -> Option<(char, &str)> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let (drive, tail) = path.split_once(':')?;
    let mut letters = drive.chars();
    match (letters.next(), letters.next()) {
        (Some(letter), None) if letter.is_ascii_alphabetic() => Some((letter, tail)),
        _ => None,
    }
}

/// Whether local words name an administration program of this host or a shared one in another
/// spelling: names ignore letter case and may carry `.exe`.
pub(super) fn host_estate_operation(words: &[ScopeWord]) -> bool {
    let names = words
        .iter()
        .filter(|word| !word.remote)
        .map(|word| {
            let name = word
                .text
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            name.strip_suffix(".exe")
                .map_or_else(|| name.clone(), str::to_owned)
        })
        .collect::<Vec<_>>();
    names.iter().any(|name| {
        name.starts_with("permission_triage_")
            || (name.starts_with("loop_") && name.contains('='))
            || matches!(
                name.as_str(),
                "reg"
                    | "sc"
                    | "schtasks"
                    | "netsh"
                    | "icacls"
                    | "takeown"
                    | "powershell"
                    | "pwsh"
                    | "cmd"
                    | "runas"
                    | "wmic"
                    | "bcdedit"
                    | "diskpart"
            )
    }) || names
        .windows(2)
        .any(|pair| matches!(pair, [first, second] if first == "git" && second == "config"))
        || estate_operation(&names)
}

/// The path that the host opens for a local word, or `None` for a word that names no file on a
/// drive or leaves its directory.
fn local_target(value: &str, cwd: &Path) -> Option<PathBuf> {
    let (mut target, names) = if let Some(rooted) = value.strip_prefix('/') {
        // Git Bash mounts each drive under its letter and its own installation at the root.
        let (drive, names) = rooted.split_once('/').unwrap_or((rooted, ""));
        let root = format!("{drive}:\\");
        drive_tail(&root)?;
        (local_path(Path::new(&root))?, names)
    } else if let Some((letter, tail)) = drive_tail(value) {
        // Without a separator the path would continue in the drive's own current directory.
        let names = tail.strip_prefix(['/', '\\'])?;
        (local_path(Path::new(&format!("{letter}:\\")))?, names)
    } else if value.starts_with('\\') {
        return None;
    } else {
        (local_path(cwd)?, value)
    };
    for name in names.split(['/', '\\']) {
        // `name:stream`, `name.` and `name ` open `name`.
        let name = name.split(':').next().unwrap_or_default();
        if name.is_empty() || name == "." {
            continue;
        }
        let name = name.trim_end_matches(['.', ' ']);
        match validate_component(OsStr::new(name)) {
            // No file has a name with such a character, so the word is text.
            Ok(_) | Err(NameRefusal::Character(_)) => target.push(name),
            Err(_) => return None,
        }
    }
    Some(target)
}

/// Whether a local word stays inside the caller's checkout or its own runs and outside everything
/// protected. Reviewed domain roots are POSIX paths, so none of them covers a local path.
pub(super) fn local_scope_path(value: &str, context: &ScopeContext<'_>) -> bool {
    let value = value.split_once('=').map_or(value, |(_, target)| target);
    if matches!(
        value,
        "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
    ) {
        return true;
    }
    let value = match value.strip_prefix(r"\\?\") {
        Some(path) if drive_tail(path).is_some() => path,
        _ => value,
    };
    if value.is_empty() || value.contains(['$', '`', '*', '?', '~', '@']) || value.contains("://") {
        return false;
    }
    let Some(target) = local_target(value, context.cwd) else {
        return false;
    };
    if !within_caller_roots(&target, context) {
        return false;
    }
    // Follow existing ancestors only to check containment, including a final link.
    let mut ancestor = target.as_path();
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                return fs::canonicalize(ancestor).is_ok_and(|real| {
                    target
                        .strip_prefix(ancestor)
                        .ok()
                        .and_then(|suffix| Some(local_path(&real)?.join(suffix)))
                        .is_some_and(|resolved| within_caller_roots(&resolved, context))
                });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename
                ) =>
            {
                let Some(parent) = ancestor.parent() else {
                    return false;
                };
                ancestor = parent;
            }
            Err(_) => return false,
        }
    }
}

/// Containment requires a certain match; every refusing rule already takes a possible one.
fn within_caller_roots(path: &Path, context: &ScopeContext<'_>) -> bool {
    let inside_checkout = is_beneath(path, context.checkout);
    let spelled = shared_spelling(path);
    (inside_checkout
        || context
            .own_runs
            .as_deref()
            .is_some_and(|runs| is_beneath(path, runs)))
        && !estate_place(path)
        && !permission_settings_path(&spelled)
        && (inside_checkout || !protected_name(&spelled))
        && !context
            .protected
            .iter()
            .map(PathBuf::as_path)
            .chain(context.peer_roots.iter().map(PathBuf::as_path))
            .any(|root| may_be_beneath(path, root))
}

/// The path with every name in the letter case of the shared list of protected names.
fn shared_spelling(path: &Path) -> PathBuf {
    path.iter()
        .map(|name| {
            let name = name.to_string_lossy().to_lowercase();
            match name.as_str() {
                "agents.md" => "AGENTS.md".to_owned(),
                "claude.md" => "CLAUDE.md".to_owned(),
                "skill.md" => "SKILL.md".to_owned(),
                _ => name,
            }
        })
        .collect()
}

/// System and program directories of any drive, and those that this host configures elsewhere. An
/// unknown system directory could be any place, so every place then counts.
fn estate_place(path: &Path) -> bool {
    // A drive root is its prefix and its separator; the third part is the first name.
    path.iter().nth(2).is_some_and(|name| {
        matches!(
            name.to_string_lossy().to_lowercase().as_str(),
            "windows" | "program files" | "program files (x86)" | "programdata"
        )
    }) || windows_directory().map_or(true, |root| may_be_beneath(path, &root))
        || [
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
        ]
        .iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .any(|root| root.is_absolute() && may_be_beneath(path, &root))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use execute_command::checks::ScopeProjectionError;

    use super::*;
    use crate::hook::{remote_scope_path, shell_scope, shell_scope_projection};
    use crate::request::Scope;
    use crate::role::{Fixture, junction, parse_registry};

    const PROGRAM: &str = r"C:\programs\permission-triage-hook.exe";
    const UNIT: &str = "superloop-permission-triage-100-7000";

    /// One observation of the process that a proof names.
    struct Observed {
        state: ProcessState,
        image: io::Result<PathBuf>,
        member: io::Result<bool>,
    }

    /// The observation that verifies the proof `100:7000`.
    fn observed() -> Observed {
        Observed {
            state: ProcessState::Live(ProcessStamp::from_raw(7_000)),
            image: Ok(PROGRAM.into()),
            member: Ok(true),
        }
    }

    fn judge(token: &str, observed: Observed) -> NestingGuard {
        let image = std::cell::Cell::new(Some(observed.image));
        let member = std::cell::Cell::new(Some(observed.member));
        verify_nesting_guard_with(
            Some(OsStr::new(token)),
            |pid| {
                assert_eq!(pid, 100);
                observed.state.clone()
            },
            |pid| {
                assert_eq!(pid, 100);
                image.take().expect("one image read")
            },
            |unit| {
                assert_eq!(unit, UNIT);
                member.take().expect("one membership read")
            },
            || Ok(PROGRAM.into()),
        )
    }

    /// ´test:unit:windows-nesting-proof-needs-process-program-and-unit´
    #[test]
    fn windows_nesting_proof_needs_process_program_and_unit() {
        // Control: every negative case differs from this one in a single fact.
        assert_eq!(judge("100:7000", observed()), NestingGuard::Verified);
        let stamp = |raw| ProcessState::Live(ProcessStamp::from_raw(raw));
        for (label, observed) in [
            (
                "wrong stamp",
                Observed {
                    state: stamp(7_001),
                    ..observed()
                },
            ),
            (
                "dead process",
                Observed {
                    state: ProcessState::Dead,
                    ..observed()
                },
            ),
            (
                "unreadable process",
                Observed {
                    state: ProcessState::Unknown("denied".to_owned()),
                    ..observed()
                },
            ),
            (
                "another program",
                Observed {
                    image: Ok(r"C:\programs\other.exe".into()),
                    ..observed()
                },
            ),
            (
                "unreadable program",
                Observed {
                    image: Err(io::ErrorKind::PermissionDenied.into()),
                    ..observed()
                },
            ),
            (
                "no member",
                Observed {
                    member: Ok(false),
                    ..observed()
                },
            ),
            (
                "unreadable membership",
                Observed {
                    member: Err(io::ErrorKind::PermissionDenied.into()),
                    ..observed()
                },
            ),
        ] {
            assert_eq!(judge("100:7000", observed), NestingGuard::Failed, "{label}");
        }
    }

    /// ´test:unit:windows-nesting-proof-refuses-every-other-grammar´
    #[test]
    fn windows_nesting_proof_refuses_every_other_grammar() {
        for token in [
            "",
            "1",
            "100",
            "100:",
            ":7000",
            "0100:7000",
            "100:7000:1",
            "100:+7",
        ] {
            assert_eq!(judge(token, observed()), NestingGuard::Failed, "{token}");
        }
        assert_eq!(verify_nesting_guard(None), NestingGuard::Absent);
    }

    /// ´test:unit:windows-supplied-nesting-proof-fails-without-host-readers´
    #[test]
    fn windows_supplied_nesting_proof_fails_without_host_readers() {
        let pid = std::process::id();
        let ProcessState::Live(stamp) = process_identity(pid) else {
            panic!("own identity");
        };
        // The proof names a live process of this program, so only the readers refuse it.
        let token = format!("{pid}:{}", stamp.as_raw());
        assert_eq!(
            verify_nesting_guard(Some(OsStr::new(&token))),
            NestingGuard::Failed
        );
        assert!(
            NESTING_GUARD_FAILURE.contains("host-unsupported: permission-triage-hook requires")
        );
    }

    fn registry(rows: &str) -> Registry {
        let texts = BTreeMap::from([("alpha.env".to_owned(), rows.as_bytes().to_vec())]);
        let registry = parse_registry(b"alpha.env\n", &texts);
        assert_eq!(registry.entries().len(), 1, "{rows}");
        registry
    }

    /// ´test:unit:windows-allocation-snapshot-compares-digest-and-workers´
    #[test]
    fn windows_allocation_snapshot_compares_digest_and_workers() {
        const ROW: &str = "LOOP_NAME=alpha\nLOOP_CWD=C:\\work\\alpha\n";
        let source = "[alpha]\nworkers = ['one', 'two']\n";
        let ledger = Allocations::parse(source).expect("ledger");
        let digest = crate::rubric::sha256_digest(source.as_bytes());
        let copied = |workers: &str, digest: &str| {
            registry(&format!(
                "{ROW}LOOP_WORKERS={workers}\nLOOP_ALLOCATIONS_SHA256={digest}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-01T00:00:00.000000000Z\n"
            ))
        };
        assert!(copies_ledger(&copied("two,one", &digest), &ledger, source));
        assert!(!copies_ledger(&copied("one", &digest), &ledger, source));
        assert!(!copies_ledger(
            &copied("one,two", &"0".repeat(64)),
            &ledger,
            source
        ));
        assert!(!copies_ledger(&registry(ROW), &ledger, source));

        let fixture = Fixture::new("hook-ledger");
        let absent = fixture.path().join("allocations.toml");
        assert_eq!(validate_ledger(&registry(ROW), &absent), Ok(()));
        assert_eq!(
            validate_ledger(&copied("one,two", &digest), &absent),
            Err("allocation snapshot ledger unavailable")
        );
    }

    /// A caller in the checkout `alpha` beside the peer `beta`, with its runs in `home`.
    struct Caller {
        _fixture: Fixture,
        checkout: PathBuf,
        runs: PathBuf,
        peer: PathBuf,
        protected: Vec<PathBuf>,
    }

    impl Caller {
        fn new(label: &str) -> Self {
            let fixture = Fixture::new(label);
            let [checkout, runs, peer] =
                ["alpha", r"home\runs", "beta"].map(|name| fixture.path().join(name));
            for directory in [&checkout, &runs, &peer] {
                fs::create_dir_all(directory).expect("directory");
            }
            Self {
                protected: vec![checkout.join("reserved")],
                peer,
                checkout,
                runs,
                _fixture: fixture,
            }
        }

        fn context<'a>(&'a self, domain: Option<&'a str>) -> ScopeContext<'a> {
            ScopeContext {
                cwd: &self.checkout,
                checkout: &self.checkout,
                own_runs: Some(self.runs.clone()),
                domain,
                protected: self.protected.clone(),
                peer_roots: std::slice::from_ref(&self.peer),
            }
        }

        fn allows(&self, value: &str) -> bool {
            local_scope_path(value, &self.context(None))
        }

        fn shell(&self, command: &str) -> Scope {
            shell_scope(command, &self.context(None)).scope()
        }
    }

    /// The spellings that Git Bash and Windows programs use for one local path.
    fn spellings(path: &Path) -> [String; 5] {
        let native = path.to_str().expect("text").to_owned();
        let slashed = native.replace('\\', "/");
        let (drive, rest) = slashed.split_at(1);
        [
            format!(r"\\?\{native}"),
            format!("/{}{}", drive.to_lowercase(), &rest[1..]),
            native.to_ascii_uppercase(),
            native,
            slashed,
        ]
    }

    /// ´test:unit:windows-scope-reads-every-spelling-of-a-local-path´
    #[test]
    fn windows_scope_reads_every_spelling_of_a_local_path() {
        let caller = Caller::new("scope-forms");
        for (path, inside) in [
            (caller.checkout.join(r"src\new.rs"), true),
            (caller.runs.join("one"), true),
            (caller.peer.join("file"), false),
            (caller.checkout.join(r"reserved\file"), false),
            (caller.checkout.join(".claude").join("settings.json"), false),
            (caller.runs.join("AGENTS.md"), false),
        ] {
            for spelled in spellings(&path) {
                assert_eq!(caller.allows(&spelled), inside, "{spelled}");
            }
        }
        for inside in [
            "src/new.rs",
            r"src\new.rs",
            ".",
            "HEAD:src/new.rs",
            "/dev/null",
        ] {
            assert!(caller.allows(inside), "{inside}");
        }
        for outside in [
            "/etc/passwd",
            "/usr/bin/env",
            "/tmp/file",
            "/",
            "//host/share/file",
            r"\\host\share\file",
            r"\\?\UNC\host\share\file",
            r"\\.\C:",
            r"\work",
            "C:",
            "C:src",
            "../beta/file",
            r"src\..\..\beta",
            "...",
            "src/.. /file",
            "nul",
            "aux.txt",
            "%USERPROFILE%/~",
        ] {
            assert!(!caller.allows(outside), "{outside}");
        }
    }

    /// ´test:unit:windows-scope-ignores-streams-and-trailing-dots-of-protected-names´
    #[test]
    fn windows_scope_ignores_streams_and_trailing_dots_of_protected_names() {
        let caller = Caller::new("scope-names");
        // Control: neighbours of the protected names stay inside.
        for inside in ["settings.jsonc", "reserved-not/file", "notes:stream"] {
            assert!(caller.allows(inside), "{inside}");
        }
        for outside in [
            "settings.json::$DATA",
            "settings.json:stream",
            "settings.json.",
            "settings.json ",
            "Settings.JSON",
            "Reserved./file",
            "RESERVED:x/file",
        ] {
            assert!(!caller.allows(outside), "{outside}");
        }
    }

    /// ´test:unit:windows-scope-follows-junctions-out-of-the-checkout´
    #[test]
    fn windows_scope_follows_junctions_out_of_the_checkout() {
        let caller = Caller::new("scope-link");
        assert!(caller.allows("link/file"));
        junction(&caller.checkout.join("link"), &caller.peer);
        assert!(!caller.allows("link/file"));
        assert!(!caller.allows("link"));
    }

    /// ´test:unit:windows-scope-keeps-system-places-with-the-estate´
    #[test]
    fn windows_scope_keeps_system_places_with_the_estate() {
        for place in [
            r"C:\Windows",
            r"d:\WINDOWS\System32",
            r"C:\Program Files\tool",
            r"C:\Program Files (x86)",
            r"E:\programdata\tool",
        ] {
            assert!(estate_place(Path::new(place)), "{place}");
        }
        for place in [r"C:\work\Windows", r"C:\Windows-notes", r"C:\"] {
            assert!(!estate_place(Path::new(place)), "{place}");
        }
        // A checkout inside such a place gives no authority over it.
        let checkout = PathBuf::from(r"C:\ProgramData\checkout");
        let context = ScopeContext {
            cwd: &checkout,
            checkout: &checkout,
            own_runs: None,
            domain: None,
            protected: Vec::new(),
            peer_roots: &[],
        };
        assert!(!local_scope_path("file", &context));
    }

    /// ´test:unit:windows-scope-knows-administration-programs-in-every-spelling´
    #[test]
    fn windows_scope_knows_administration_programs_in_every_spelling() {
        let caller = Caller::new("scope-programs");
        for inside in [
            "ls src",
            "git status",
            "regedit-notes",
            "echo loop_utils.py",
        ] {
            assert_eq!(caller.shell(inside), Scope::Loop, "{inside}");
        }
        for outside in [
            "reg query x",
            "REG.EXE query x",
            "sc.exe stop x",
            "schtasks.exe",
            "netsh x",
            "icacls x",
            "takeown x",
            "powershell -c x",
            "pwsh.exe -c x",
            "Cmd.exe x",
            "runas x",
            "wmic x",
            "bcdedit",
            "DiskPart",
            "Docker.exe ps",
            "GIT.exe config x",
            "Npm install -g x",
            "permission_triage_mode=audit ls",
            "loop_name=beta ls",
        ] {
            assert_eq!(caller.shell(outside), Scope::Estate, "{outside}");
        }
    }

    /// ´test:unit:windows-scope-reads-a-drive-letter-with-its-path´
    #[test]
    fn windows_scope_reads_a_drive_letter_with_its_path() {
        let views = |text: &str, remote| {
            let word = ScopeWord {
                text: text.to_owned(),
                remote,
            };
            scope_word_views(&word)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(views("C:/work", false), ["C:/work"]);
        assert_eq!(views(r"\\?\C:\work", false), [r"\\?\C:\work"]);
        assert_eq!(views("--to=C:/work", false), ["--to=C:/work", "C:/work"]);
        assert!(!views("-fC:/work", false).contains(&"/work".to_owned()));
        // No drive: a longer name, a letter inside a word and a word for a remote host.
        assert_eq!(views("host:/work", false), ["host:/work", "/work"]);
        assert!(views("xC:/work", false).contains(&"/work".to_owned()));
        assert_eq!(views("C:/work", true), ["C:/work", "/work"]);

        let caller = Caller::new("scope-drive");
        let slashed = caller.checkout.to_str().expect("text").replace('\\', "/");
        assert_eq!(caller.shell(&format!("cat '{slashed}/file'")), Scope::Loop);
        // The file is inside, but a further shell would read a drive-relative path.
        let native = caller.checkout.join("file");
        let native = native.to_str().expect("text");
        assert!(caller.allows(native));
        assert_eq!(caller.shell(&format!("cat '{native}'")), Scope::Estate);
        assert_eq!(caller.shell("cat host:/etc/passwd"), Scope::Estate);
        let refused = Err(ScopeProjectionError::Syntax);
        assert_eq!(
            shell_scope_projection(refused, &caller.context(None)).scope(),
            Scope::Estate
        );
    }

    /// ´test:unit:windows-scope-refuses-commands-that-may-lose-a-separator´
    #[test]
    fn windows_scope_refuses_commands_that_may_lose_a_separator() {
        let caller = Caller::new("scope-quotes");
        for inside in [
            r#"cat "src/new.rs""#,
            r#"cat "src\\new.rs""#,
            r"cat 'src\new.rs'",
            r"cat src\\new.rs",
            r#"cat "one \"two\"""#,
            r#"bash -c "cat \"src/new.rs\"""#,
        ] {
            assert_eq!(caller.shell(inside), Scope::Loop, "{inside}");
        }
        for outside in [
            r#"cat "..\beta\file""#,
            r#"cat "..\\beta\\file""#,
            r#"cat "local\settings.json""#,
            r#"cat "\Windows\x""#,
            // The kept backslashes appear only in the text of the inner shell.
            r#"bash -c "cat \"..\\beta\\file\"""#,
            "cat \".\\\n./beta/file\"",
            // The coarse rule also refuses a backslash outside the double quotes.
            r#"grep "word" 'src\new.rs'"#,
        ] {
            assert_eq!(caller.shell(outside), Scope::Estate, "{outside}");
        }
    }

    /// ´test:unit:windows-scope-reads-a-backslash-after-a-leading-dash´
    #[test]
    fn windows_scope_reads_a_backslash_after_a_leading_dash() {
        let caller = Caller::new("scope-dash");
        assert_eq!(caller.shell(r"cat -- '-\src\file'"), Scope::Loop);
        for outside in [r"cat -- '-\..\..\beta\file'", "cat -- -/../../beta/file"] {
            assert_eq!(caller.shell(outside), Scope::Estate, "{outside}");
        }
    }

    /// ´test:unit:windows-scope-judges-remote-words-as-posix-paths´
    #[test]
    fn windows_scope_judges_remote_words_as_posix_paths() {
        let caller = Caller::new("scope-remote");
        // A rubric declares a root only with its final separator.
        let domain = "The loop owns `/srv/data/` on its server.";
        let judge = |value: &str| remote_scope_path(value, &caller.context(Some(domain))).scope();
        for inside in [
            "/srv/data/file",
            "//srv//data/./file",
            "relative/file",
            "/dev/null",
            "C:/file",
        ] {
            assert_eq!(judge(inside), Scope::Loop, "{inside}");
        }
        for outside in [
            "/srv/data-lookalike",
            r"/srv/data\file",
            "/srv/data/../other",
            "/etc/passwd",
            "//etc/passwd",
            "/srv/data/.ssh/key",
            "/srv/other",
            "/c/work",
        ] {
            assert_eq!(judge(outside), Scope::Estate, "{outside}");
        }
    }
}
