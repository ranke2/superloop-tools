use std::io::{self, Write as _};
use std::process::ExitCode;
use std::time::Instant;

use super::{
    Backend as _, CodexBackend, execute, fallback_report, fallback_result, internal_diagnostic,
    parse_args, publication_diagnostic, publish, read_prompt, runtime_diagnostic, usage_diagnostic,
};

pub fn main(arguments: Vec<std::ffi::OsString>) -> ExitCode {
    if matches!(arguments.as_slice(), [arg] if arg == "--runtime-contract") {
        return if io::stdout().lock().write_all(b"boxed-runtime 1\n").is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    install_panic_hook();
    let started = Instant::now();
    let backend = CodexBackend;
    match std::panic::catch_unwind(|| run_main(started, backend, arguments)) {
        Ok(exit) => exit,
        Err(_panic) => {
            let result = fallback_result(
                1,
                0,
                internal_diagnostic(backend.name()),
                "unknown",
                "unknown",
                started.elapsed().as_secs(),
            );
            publish_result(&result, backend.name());
            ExitCode::from(1)
        }
    }
}

fn run_main(
    started: Instant,
    backend: CodexBackend,
    arguments: Vec<std::ffi::OsString>,
) -> ExitCode {
    #[cfg(debug_assertions)]
    assert!(
        std::env::var_os("CODEX_LANE_TEST_PANIC").is_none(),
        "injected panic before argument handling"
    );

    #[cfg(windows)]
    if let Some((config, refusal)) = super::invocation_refusal(&arguments) {
        publish_resume_diagnostic(format!("{}: {refusal}\n", backend.name()).as_bytes());
        let wall = started.elapsed().as_secs();
        let result = fallback_report(2, config.budget(), config.name(), "unknown", wall);
        publish_result(&result, backend.name());
        return ExitCode::from(2);
    }

    let directory_error = directory_diagnostic(&arguments);
    let priority_root = super::super::invocation_runs_root(&arguments);
    let config = match parse_args(arguments) {
        Ok(config) => config,
        Err(error) => {
            let refusal = error.refusal_diagnostic(backend.name());
            // The lifecycle judges the spelling of a resume directory first. An operand
            // that is relative or names no directory keeps its usage answer.
            #[cfg(windows)]
            let refusal = refusal.filter(|line| {
                directory_error.is_none() || !line.starts_with(b"codex-lane: host-unsupported: ")
            });
            let result = refusal.or(directory_error).map_or_else(
                || {
                    fallback_result(
                        2,
                        error.budget(),
                        usage_diagnostic(backend.name()),
                        "unknown",
                        "unknown",
                        started.elapsed().as_secs(),
                    )
                },
                |diagnostic| {
                    publish_resume_diagnostic(&diagnostic);
                    fallback_report(
                        2,
                        error.budget(),
                        "unknown",
                        "unknown",
                        started.elapsed().as_secs(),
                    )
                },
            );
            publish_result(&result, backend.name());
            return ExitCode::from(2);
        }
    };
    if let Some(diagnostic) = config.crash_recovery_diagnostic(backend.name()) {
        publish_resume_diagnostic(&diagnostic);
    }

    #[cfg(debug_assertions)]
    assert!(
        std::env::var_os("CODEX_LANE_TEST_PANIC_AFTER_PARSE").is_none(),
        "injected panic after argument handling"
    );

    let prompt = match read_prompt(&config) {
        Ok(prompt) => prompt,
        Err(_error) => {
            let result = fallback_result(
                1,
                config.budget(),
                runtime_diagnostic(backend.name()),
                config.name(),
                "unknown",
                started.elapsed().as_secs(),
            );
            publish_result(&result, backend.name());
            return ExitCode::from(1);
        }
    };
    super::super::establish_priority(priority_root.as_deref());
    let result = execute(&config, &prompt);
    if let Some(diagnostic) = result.stderr_diagnostic() {
        publish_resume_diagnostic(diagnostic);
    }
    publish_result(&result, backend.name());
    ExitCode::from(result.status())
}

fn directory_diagnostic(arguments: &[std::ffi::OsString]) -> Option<Vec<u8>> {
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let bytes = argument.as_encoded_bytes();
        if bytes == b"--" || bytes == b"-" || !bytes.starts_with(b"-") {
            break;
        }
        if bytes.starts_with(b"--") {
            if bytes != b"--ignore-pool" {
                arguments.next()?;
            }
            continue;
        }
        for (index, option) in bytes.iter().enumerate().skip(1) {
            if *option == b'P' {
                continue;
            }
            let value = if index + 1 < bytes.len() {
                attached_value(argument, index + 1)?
            } else if let Some(value) = arguments.next() {
                value.as_os_str()
            } else {
                return (*option == b'd').then(|| b"codex-lane: usage_error: -d received no value; expected an absolute existing run directory\n".to_vec());
            };
            if *option == b'd' {
                let path = std::path::Path::new(value);
                if !path.is_absolute() || !path.is_dir() {
                    let value = value.to_string_lossy();
                    return Some(format!("codex-lane: usage_error: -d received {value:?}; expected an absolute existing run directory\n").into_bytes());
                }
            }
            break;
        }
    }
    None
}

/// The value attached to a short option, as the bytes after the option letter.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // the Windows sibling refuses text it cannot split
fn attached_value(argument: &std::ffi::OsStr, start: usize) -> Option<&std::ffi::OsStr> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(std::ffi::OsStr::from_bytes(&argument.as_bytes()[start..]))
}

/// The value attached to a short option, split as Unicode text. An argument that
/// is not Unicode, or whose option is no ASCII letter, has none here; the option
/// parser refuses it by name.
#[cfg(windows)]
fn attached_value(argument: &std::ffi::OsStr, start: usize) -> Option<&std::ffi::OsStr> {
    argument.to_str()?.get(start..).map(std::ffi::OsStr::new)
}

fn publish_result(result: &super::LaneResult, backend_name: &str) {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    if publish(&mut output, result).is_err() {
        let stderr = io::stderr();
        let mut fallback = stderr.lock();
        let _ignored = fallback
            .write_all(&publication_diagnostic(backend_name))
            .and_then(|()| fallback.flush());
    }
}

fn publish_resume_diagnostic(diagnostic: &[u8]) {
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let _ignored = output.write_all(diagnostic).and_then(|()| output.flush());
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_panic| {}));
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt as _;

    use super::directory_diagnostic;

    /// # Panics
    /// Panics if an attached directory is cut or an existing one is refused.
    /// ´test:unit:windows-attached-run-directories-are-named-whole´
    #[test]
    fn windows_attached_run_directories_are_named_whole() {
        let named = directory_diagnostic(&["-dLäufe eins".into()]).expect("relative directory");
        assert_eq!(
            String::from_utf8(named).expect("UTF-8 diagnostic"),
            "codex-lane: usage_error: -d received \"Läufe eins\"; expected an absolute existing run directory\n"
        );
        let mut present = OsString::from("-d");
        present.push(std::env::temp_dir());
        assert_eq!(directory_diagnostic(&[present]), None);
    }

    /// # Panics
    /// Panics if text without a letter boundary is split or replaced.
    /// ´test:unit:windows-unsplittable-arguments-carry-no-directory´
    #[test]
    fn windows_unsplittable_arguments_carry_no_directory() {
        let unpaired = OsString::from_wide(&[u16::from(b'-'), u16::from(b'd'), 0xd800]);
        for argument in [unpaired, OsString::from("-ä")] {
            assert_eq!(directory_diagnostic(&[argument]), None);
        }
    }
}
