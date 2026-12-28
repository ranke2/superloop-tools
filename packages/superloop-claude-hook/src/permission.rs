use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(windows)]
use std::path::{Component, Path, Prefix};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
use superloop_cli_common::platform::validate_component;

use crate::Reply;
#[cfg(windows)]
use windows::invoke_checked;

/// Setting that names the loop whose estate the rules describe, on this host.
#[cfg(unix)]
const ESTATE: &str = "PERMISSION_TRIAGE_ESTATE_UID";
/// Setting that names the loop whose estate the rules describe, on this host.
#[cfg(windows)]
const ESTATE: &str = "PERMISSION_TRIAGE_ESTATE_LOOP";

/// Punctuation that an instance value may contain.
#[cfg(unix)]
const PUNCTUATION: &[u8] = b"_./,:@%+-";
/// Punctuation that an instance value may contain; paths here have a separator more.
#[cfg(windows)]
const PUNCTUATION: &[u8] = b"_./,:@%+-\\";

/// The denial of a path whose characters the instance grammar does not admit.
#[cfg(windows)]
const UNREPRESENTABLE: &str = "name-not-representable: an instance path holds a space or a character beyond ASCII: write it with forward slashes, without spaces and in ASCII";

const VARIABLES: [&str; 10] = [
    "PERMISSION_TRIAGE_STATE_ROOT",
    "PERMISSION_TRIAGE_MODE",
    "PERMISSION_TRIAGE_ISOLATION",
    "PERMISSION_TRIAGE_OWNER_RUBRIC",
    "PERMISSION_TRIAGE_HOOK_CEILING_MS",
    "PERMISSION_TRIAGE_MODEL",
    "PERMISSION_TRIAGE_MODEL_DEADLINE_MS",
    "PERMISSION_TRIAGE_CLI",
    "PERMISSION_TRIAGE_LOOP_REGISTRY",
    ESTATE,
];

/// Run the permission helper and pass on its judgment.
pub fn invoke(input: &[u8]) -> Reply {
    invoke_checked(input).unwrap_or_else(Reply::refusal)
}

#[cfg(unix)]
fn invoke_checked(input: &[u8]) -> Result<Reply, &'static str> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or("instance file missing")?;
    let instance = option_env!("PERMISSION_TRIAGE_INSTANCE")
        .map_or_else(|| home.join(".claude/permission-triage.env"), PathBuf::from);
    let binary = option_env!("PERMISSION_TRIAGE_HOOK_BIN").map_or_else(
        || home.join(".local/libexec/superloop/hooks/permission-triage-hook"),
        PathBuf::from,
    );
    if !instance.is_absolute() || !regular(&instance) {
        return Err("instance file missing");
    }
    if !binary.is_absolute() || !regular(&binary) {
        return Err("hook binary missing");
    }
    let mut file = File::open(&binary).map_err(|_| "hook binary missing")?;
    let mut magic = [0; 4];
    if file
        .metadata()
        .map_err(|_| "hook binary missing")?
        .permissions()
        .mode()
        & 0o111
        == 0
        || file.read_exact(&mut magic).is_err()
        || magic != *b"\x7fELF"
    {
        return Err("hook binary missing");
    }
    let instance = fs::read_to_string(&instance).map_err(|_| "instance file missing")?;
    let values = parse_instance(&instance)?;
    let mut command = Command::new(binary);
    command
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in VARIABLES {
        command.env_remove(key);
    }
    command.envs(values);
    let mut child = command.spawn().map_err(|_| "wrapper internal error")?;
    let mut stdin = child.stdin.take().ok_or("wrapper internal error")?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child
        .wait_with_output()
        .map_err(|_| "wrapper internal error")?;
    let written = writer.join().map_err(|_| "wrapper internal error")?;
    if written.is_err() {
        return Err("wrapper internal error");
    }
    let status = output
        .status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .ok_or("wrapper internal error")?;
    judged(status, output.stdout, output.stderr)
}

/// Pass on only an answer that the helper's contract knows.
fn judged(status: u8, stdout: Vec<u8>, stderr: Vec<u8>) -> Result<Reply, &'static str> {
    if status != 0 && status != 2 {
        return Err("wrapper internal error");
    }
    if !stdout.is_empty() || status != 0 {
        let valid = serde_json::from_slice::<serde_json::Value>(&stdout).is_ok_and(|value| {
            let response = &value["hookSpecificOutput"];
            response["hookEventName"] == "PreToolUse"
                && (response["permissionDecision"] == "deny"
                    || (status == 0 && response["permissionDecision"] == "allow"))
        });
        if !valid {
            return Err("wrapper internal error");
        }
    }
    Ok(Reply {
        status,
        stdout,
        stderr,
    })
}

#[cfg(unix)]
fn regular(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

fn parse_instance(input: &str) -> Result<BTreeMap<&str, &str>, &'static str> {
    let mut values = BTreeMap::new();
    for line in input.split_terminator('\n') {
        let (key, value) = line.split_once('=').ok_or("instance file malformed")?;
        #[cfg(windows)]
        require_representable_path(key, value)?;
        if !VARIABLES.contains(&key)
            || key == "PERMISSION_TRIAGE_ISOLATION"
            || value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || PUNCTUATION.contains(&byte))
            || values.insert(key, value).is_some()
        {
            return Err("instance file malformed");
        }
        let valid = match key {
            "PERMISSION_TRIAGE_MODE" => matches!(value, "audit" | "enforce"),
            "PERMISSION_TRIAGE_CLI" | "PERMISSION_TRIAGE_LOOP_REGISTRY" => rooted(value),
            #[cfg(windows)]
            "PERMISSION_TRIAGE_STATE_ROOT" | "PERMISSION_TRIAGE_OWNER_RUBRIC" => rooted(value),
            #[cfg(windows)]
            "PERMISSION_TRIAGE_MODEL" => !value.contains('\\'),
            ESTATE => estate(value),
            "PERMISSION_TRIAGE_HOOK_CEILING_MS" => milliseconds(value, 60_000),
            "PERMISSION_TRIAGE_MODEL_DEADLINE_MS" => milliseconds(value, 55_000),
            _ => true,
        };
        if !valid {
            return Err("instance file malformed");
        }
    }
    if [
        "PERMISSION_TRIAGE_MODE",
        "PERMISSION_TRIAGE_STATE_ROOT",
        "PERMISSION_TRIAGE_CLI",
    ]
    .iter()
    .any(|key| !values.contains_key(key))
    {
        return Err("instance file malformed");
    }
    Ok(values)
}

/// A path as the helper requires it for its programs and files.
#[cfg(unix)]
fn rooted(value: &str) -> bool {
    value.starts_with('/')
}

/// A path in the one form that the assembler of `permission-triage` accepts too: plain names
/// below a drive, so no share, device, stream or parent component.
#[cfg(windows)]
fn rooted(value: &str) -> bool {
    let mut parts = Path::new(value).components();
    matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && parts.next() == Some(Component::RootDir)
        && parts
            .all(|part| matches!(part, Component::Normal(name) if validate_component(name).is_ok()))
}

/// Refuse by name, as the assembler does, a path that the instance grammar cannot carry.
#[cfg(windows)]
fn require_representable_path(key: &str, value: &str) -> Result<(), &'static str> {
    let names_path = matches!(
        key,
        "PERMISSION_TRIAGE_STATE_ROOT"
            | "PERMISSION_TRIAGE_OWNER_RUBRIC"
            | "PERMISSION_TRIAGE_CLI"
            | "PERMISSION_TRIAGE_LOOP_REGISTRY"
    );
    if names_path && (value.contains(' ') || !value.is_ascii()) {
        return Err(UNREPRESENTABLE);
    }
    Ok(())
}

/// A user number, by which the rules know the loop.
#[cfg(unix)]
fn estate(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_digit())
}

/// A loop name, by which the rules know the loop.
#[cfg(windows)]
fn estate(value: &str) -> bool {
    loop_home::validate_name(value).is_ok()
}

fn milliseconds(value: &str, ceiling: u32) -> bool {
    value.len() <= 5
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u32>()
            .is_ok_and(|number| number > 0 && number <= ceiling)
}

#[cfg(all(test, windows))]
mod tests {
    use super::parse_instance;

    /// The assembler of `permission-triage` judges the same table in its test
    /// `windows_instance_paths_have_the_judgement_of_the_hook_adapter`. One spelling is
    /// judged apart: the backslash, which this program accepts and the assembler refuses.
    /// ´test:unit:windows-instance-paths-have-the-judgement-of-the-assembler´
    #[test]
    fn windows_instance_paths_have_the_judgement_of_the_assembler() {
        const MALFORMED: Result<(), &str> = Err("instance file malformed");
        const UNREPRESENTABLE: Result<(), &str> = Err(super::UNREPRESENTABLE);
        const KEYS: [&str; 4] = [
            "PERMISSION_TRIAGE_STATE_ROOT",
            "PERMISSION_TRIAGE_OWNER_RUBRIC",
            "PERMISSION_TRIAGE_CLI",
            "PERMISSION_TRIAGE_LOOP_REGISTRY",
        ];
        for (value, expected) in [
            ("C:/work/local/x.exe", Ok(())),
            ("C:/work/local/./x.exe", Ok(())),
            ("C:/work/local//x.exe", Ok(())),
            ("C:/work/local/a,b@c%d+e-f_g.exe", Ok(())),
            ("work/local/x.exe", MALFORMED),
            ("C:work/local/x.exe", MALFORMED),
            ("/work/local/x.exe", MALFORMED),
            ("//host/share/x.exe", MALFORMED),
            ("C:/work/local/../x.exe", MALFORMED),
            ("C:/work/local/nul.exe", MALFORMED),
            ("C:/work/local/x.exe.", MALFORMED),
            ("C:/work/local/x.exe:stream", MALFORMED),
            ("C:/work/local/x~1.exe", MALFORMED),
            ("C:/work/local/x;y.exe", MALFORMED),
            ("C:/work/local/my x.exe", UNREPRESENTABLE),
            ("C:/work/local/my x;y.exe", UNREPRESENTABLE),
            ("C:/work/local/\u{f6}.exe", UNREPRESENTABLE),
            // The assembler refuses each of these as not representable.
            (r"C:\work\local\x.exe", Ok(())),
            (r"C:/work\local/x.exe", Ok(())),
            (r"C:\work\..\x.exe", MALFORMED),
            (r"\\host\share\x.exe", MALFORMED),
        ] {
            for varied in KEYS {
                let mut text = "PERMISSION_TRIAGE_MODE=audit\n".to_owned();
                for key in KEYS {
                    let path = if key == varied {
                        value
                    } else {
                        "C:/work/local/plain"
                    };
                    text.extend([key, "=", path, "\n"]);
                }
                assert_eq!(
                    parse_instance(&text).map(drop),
                    expected,
                    "{varied}={value}"
                );
            }
        }
        for model in ["a\\b", "a b"] {
            let text = format!("PERMISSION_TRIAGE_MODEL={model}\n");
            assert_eq!(parse_instance(&text).map(drop), MALFORMED, "{model}");
        }
    }
}
