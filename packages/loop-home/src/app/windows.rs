//! Windows sibling of the entry: `show` reports a registry row, `enter`, `provision`
//! and `run-bridge` enter a loop by its registered boundary, `verify` reports what its
//! entry gives, `driver-launch` starts the configured driver there and `driver-host`
//! outside the loop, the private steps `ensure-roots` and `inspect-roots` run, the
//! private word `_agent-runner` runs the door agent's checks, and every other command
//! refuses by name, because its boundary rests on Linux identities, mounts, signals or
//! descriptors.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

use super::windows_entry::{
    ENTERED, Entered, Entry, Launch, PROBE, Step, list_inbox, verify_probe,
};
use super::{Action, parse_invocation, publish_error};
use crate::ensure::{ensure_roots_entry, inspect_roots_entry};
use crate::registry::Boundary;
use crate::runner::{AGENT_RUNNER, agent_runner, publication_error};
use crate::{LoopError, Runner, load_registry};

/// Words that `worker_provision` answers.
const WORKER_MAIL_WORDS: [&str; 3] = [
    "_mail-worker-birth",
    "_mail-worker-state",
    "_mail-worker-pins",
];

/// Words that `provision` answers.
const LOOP_MAIL_WORDS: [&str; 3] = ["_mail-provision", "_mail-configure", "_mail-journal"];

/// Words answered before the public grammar, each with the property it needs.
const REFUSED_WORDS: [(&str, &str); 10] = [
    ("migrate-cache", "linux-cache-layout"),
    ("_door-rubric", "sealed-descriptor-transport"),
    ("_door-agent", "sealed-descriptor-transport"),
    ("_door-metadata", "sealed-descriptor-transport"),
    ("_door-consumer", "sealed-descriptor-transport"),
    ("_supervise-command", "signal-relay"),
    ("bind-custody", "mount-namespace"),
    ("_mail-group", "linux-mail-groups"),
    ("lane-install-private", "worker-identity"),
    ("_migrate-cache", "linux-cache-layout"),
];

/// The loop of a public command and its entry, or the loop alone whose row `show`
/// reports. Every other command refuses.
fn admitted(action: &Action) -> Result<(&str, Option<Step<'_>>), LoopError> {
    let (command, property) = match action {
        Action::Enter { name, command } => return Ok((name, Some(Step::Enter(command)))),
        Action::Provision { name } => return Ok((name, Some(Step::Provision))),
        Action::Bridge {
            kind,
            name,
            arguments,
        } => return Ok((name, Some(Step::Bridge(*kind, arguments)))),
        Action::DriverLaunch {
            name,
            run,
            driver_bin,
            run_dir,
            backend,
            arguments,
        } => {
            let launch = Launch {
                run,
                driver_bin,
                run_dir,
                backend: *backend,
                arguments,
            };
            return Ok((name, Some(Step::Launch(launch))));
        }
        Action::DriverCredential { .. } => ("driver-credential", "sign-in-publication"),
        Action::Verify { name } => return Ok((name, Some(Step::Verify))),
        Action::Registry { name } => return Ok((name, None)),
    };
    Err(LoopError::host_unsupported(command, property))
}

/// Take the private word of the entered half with its three operands off the arguments.
fn take_entered(arguments: &mut Vec<OsString>) -> Result<Option<Entered>, LoopError> {
    if arguments.first().is_none_or(|word| word != ENTERED) {
        return Ok(None);
    }
    let absolute = |place: usize| {
        arguments
            .get(place)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let boundary = arguments
        .get(3)
        .and_then(|word| word.to_str())
        .and_then(Boundary::parse);
    let (Some(area), Some(report), Some(boundary)) = (absolute(1), absolute(2), boundary) else {
        return Err(LoopError::refusal(format!(
            "usage: superloop {ENTERED} AREA REPORT BOUNDARY COMMAND..."
        )));
    };
    arguments.drain(..4);
    Ok(Some(Entered {
        area,
        report,
        boundary,
    }))
}

/// Run `superloop` on Windows, where every command but `show`, `verify`, the entry of a
/// loop, the two driver starts, the two root steps and the door agent's word refuses with
/// status 2.
///
/// Malformed public commands keep their usage refusal. A refused command reads
/// nothing from the registry or the profile directory and creates, starts and
/// reprioritizes nothing.
#[must_use]
pub fn enter_loop_entry<I, A, R, W, E>(
    argv0: &OsStr,
    arguments: I,
    runner: &mut R,
    output: &mut W,
    error: &mut E,
    priority: &mut impl FnMut(&str, &mut E) -> Option<String>,
) -> u8
where
    I: IntoIterator<Item = A>,
    A: Into<OsString>,
    R: Runner,
    W: io::Write,
    E: io::Write,
{
    let mut arguments: Vec<OsString> = arguments.into_iter().map(Into::into).collect();
    if let [word, operands @ ..] = arguments.as_slice() {
        if word == "ensure-roots" {
            return ensure_roots_entry(operands, error);
        }
        if word == "inspect-roots" {
            return inspect_roots_entry(operands, error);
        }
        if word == "driver-host" {
            return crate::driver_host::entry(operands, output, error, priority);
        }
        if WORKER_MAIL_WORDS.iter().any(|mail| word == *mail) {
            return crate::mail::worker_provision::entry(&arguments, error);
        }
        if LOOP_MAIL_WORDS.iter().any(|mail| word == *mail) {
            return crate::mail::provision::entry(&arguments, output, error);
        }
        if word == AGENT_RUNNER {
            return agent_runner(operands, io::stdin().lock(), output)
                .map_or_else(|failure| publish_error(error, &failure), |()| 0);
        }
        if word == "_list-inbox" {
            return list_inbox(operands, output)
                .map_or_else(|failure| publish_error(error, &failure), |()| 0);
        }
        if word == PROBE {
            return verify_probe(operands, output)
                .map_or_else(|failure| publish_error(error, &failure), |()| 0);
        }
    }
    if let Some((command, property)) = arguments
        .first()
        .and_then(|word| REFUSED_WORDS.iter().find(|(command, _)| word == *command))
    {
        return publish_error(error, &LoopError::host_unsupported(command, property));
    }
    let entered = match take_entered(&mut arguments) {
        Ok(entered) => entered,
        Err(failure) => return publish_error(error, &failure),
    };
    // The entered half receives the words of `run-bridge`, whatever its file is called.
    let argv0 = entered.as_ref().map_or(argv0, |_| OsStr::new("superloop"));
    let registry = std::env::var_os("ENTER_LOOP_REGISTRY");
    let profile = std::env::home_dir();
    let status = parse_invocation(
        argv0,
        arguments,
        registry.as_deref(),
        profile.as_deref().map(Path::as_os_str),
    )
    .and_then(|invocation| {
        let (name, step) = admitted(&invocation.action)?;
        let registry = load_registry(&invocation.registry)?;
        let record = registry.row(name, &invocation.caller_home)?;
        let runs_root = registry.runs_root(&record.name);
        // As on Unix `verify` alone changes no priority.
        let marker = if matches!(step, Some(Step::Verify)) {
            None
        } else {
            priority(&record.name, error)
        };
        if let Some(step) = step {
            let entry = Entry {
                step,
                record: &record,
                runs_root,
                caller_home: &invocation.caller_home,
                json: invocation.json,
                marker,
            };
            return match &entered {
                Some(entered) => entry.run_inside(entered, runner, output),
                None if matches!(step, Step::Verify) => entry.verify(runner, output, error),
                None => entry.run(runner, error),
            };
        }
        writeln!(
            output,
            "{}",
            record.to_registry_json_with_runs_root(runs_root)
        )
        .map(|()| 0)
        .map_err(|failure| publication_error(&failure))
    });
    status.unwrap_or_else(|failure| publish_error(error, &failure))
}

#[cfg(test)]
mod tests {
    use super::{LOOP_MAIL_WORDS, REFUSED_WORDS, WORKER_MAIL_WORDS};

    /// ´claim:loophome:an-intercepted-windows-word-is-refused-exactly-when-nothing-else-answers-it´
    /// ´test:unit:windows-refuses-every-intercepted-word´
    #[test]
    fn windows_refuses_every_intercepted_word() {
        for word in crate::app::INTERCEPTED_WORDS {
            assert_eq!(
                REFUSED_WORDS.iter().any(|(command, _)| *command == word),
                !["ensure-roots", "inspect-roots"].contains(&word)
                    && !WORKER_MAIL_WORDS.contains(&word)
                    && !LOOP_MAIL_WORDS.contains(&word),
                "{word}"
            );
        }
    }
}
