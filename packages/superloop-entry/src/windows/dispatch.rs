//! Commands of the main program on a Windows host.

use super::program::io_refusal;
use super::{
    Endpoint, accounts, area as area_on_disk, client, exposure, held, lock, status, token, wide,
};
use crate::PROGRAM;
use crate::area;
use crate::entry_mark::{HelperName, LoopName, SidText, marks};
use crate::invocation::{self, Invocation};
use crate::refusal::{Refusal, Word};
use crate::strength::{Strength, require};
use crate::wire::{EnterRequest, Reply};
use std::ffi::{OsStr, OsString};
use std::fmt::Display;
use std::io::{self, Write};
use std::path::PathBuf;

/// Run the command and return the exit value of the process. `restricted` is the
/// outcome of the library restriction, which precedes everything else.
#[must_use]
pub fn run(restricted: Result<(), Refusal>, arguments: Vec<OsString>) -> u32 {
    let invocation = restricted.and_then(|()| invocation::parse(arguments));
    let json = matches!(
        invocation,
        Ok(Invocation::Enter { json: true, .. } | Invocation::Status { json: true })
    );
    invocation
        .and_then(execute)
        .unwrap_or_else(|refusal| report(&refusal, PROGRAM, json))
}

/// Write a refusal to the error stream and return its exit value.
#[must_use]
pub fn report(refusal: &Refusal, program: &str, json: bool) -> u32 {
    // The status carries the refusal when the error stream is closed.
    let _written = refusal.write_to(program, json, &mut io::stderr().lock());
    u32::from(refusal.word.status())
}

/// Sentence of every command that needs the service strength.
const NOT_OFFERED: &str = "the service strength is not offered: a measurement found administrator rights behind its logon; use --strength lock or --strength owner";

/// Refuse every command that sets the service strength up, serves it, checks it or enters
/// by it. Whatever only looks at a service of an earlier build or takes it away passes, and
/// so do the parts that a running service starts itself.
const fn require_offered(invocation: &Invocation) -> Result<(), Refusal> {
    match invocation {
        Invocation::Setup { .. }
        | Invocation::Service
        | Invocation::Exposure { .. }
        | Invocation::Enter {
            strength: Strength::Service,
            ..
        }
        | Invocation::AreaCreate {
            strength: Strength::Service,
            ..
        } => Err(Refusal::with_detail(Word::HostUnsupported, NOT_OFFERED)),
        Invocation::Enter {
            strength: Strength::Lock | Strength::Owner,
            ..
        }
        | Invocation::AreaCreate {
            strength: Strength::Lock | Strength::Owner,
            ..
        }
        | Invocation::AreaPath { .. }
        | Invocation::AreaCheck { .. }
        | Invocation::AreaRepair { .. }
        | Invocation::ExposureProbe { .. }
        | Invocation::ExposureIdle
        | Invocation::Sweep
        | Invocation::Status { .. }
        | Invocation::Remove { .. }
        | Invocation::Stage { .. } => Ok(()),
    }
}

/// Carry out one command that is offered. `stage` and `service` need no output of their own.
fn execute(invocation: Invocation) -> Result<u32, Refusal> {
    require_offered(&invocation)?;
    match invocation {
        Invocation::Stage { pipe } => Ok(super::stage::run(&pipe)),
        Invocation::Service => super::service::run(Endpoint::installed()?).map(|()| 0),
        Invocation::Setup {
            expect,
            owner,
            answer,
        } => super::setup::install(&expect, owner.as_deref(), answer.as_deref()).map(|()| 0),
        Invocation::Remove { areas, answer } => {
            super::setup::remove(areas, answer.as_deref()).map(|()| 0)
        }
        Invocation::Enter {
            strength,
            helper,
            json: _,
            name,
            program,
            arguments,
        } => enter(strength, helper, name, &program, &arguments),
        Invocation::AreaCreate { name, strength } => create_area(strength, &name),
        Invocation::AreaPath { name, strength } => {
            let path = match strength {
                Strength::Service => service_area(&name)?.0,
                Strength::Lock | Strength::Owner => area::lock_area(&user_root()?, &name),
            };
            say(wide::exact(path.as_os_str())?)
        }
        Invocation::AreaCheck { name } => check_area(&name),
        Invocation::AreaRepair { name, owner } => {
            let owner = owner.map_or_else(
                || token::current_facts().map(|facts| facts.user),
                |owner| accounts::local_user(&owner),
            )?;
            let loops = area_on_disk::check_root(&Endpoint::installed()?.data_root)?;
            say(area_on_disk::repair(&loops, &owner, &name)?)
        }
        Invocation::Sweep => {
            let closed = lock::sweep(&user_root()?)?;
            say(format_args!("closed: {closed}"))
        }
        Invocation::Exposure { name } => exposure::check(name),
        Invocation::ExposureProbe { name } => exposure::probe(&name),
        Invocation::ExposureIdle => Ok(exposure::idle()),
        Invocation::Status { json } => show_status(json),
    }
}

/// Enter with exactly the requested strength.
fn enter(
    strength: Strength,
    helper: Option<HelperName>,
    name: LoopName,
    program: &OsStr,
    arguments: &[OsString],
) -> Result<u32, Refusal> {
    let launch = client::launch_of_caller(program, arguments)?;
    match strength {
        Strength::Service => {
            let (streams, console) = client::streams_of_caller()?;
            let request = EnterRequest {
                name,
                helper,
                launch,
                console,
                streams,
            };
            client::enter(&Endpoint::installed()?.pipe, &request)
        }
        Strength::Lock => lock::enter(&user_root()?, &name, &launch),
        Strength::Owner => lock::enter_unseparated(&user_root()?, &name, &launch),
    }
}

fn create_area(strength: Strength, name: &LoopName) -> Result<u32, Refusal> {
    match strength {
        Strength::Service => {
            let reply = client::create_area(&Endpoint::installed()?.pipe, name)?;
            return say(if reply == Reply::Exists {
                "exists"
            } else {
                "created"
            });
        }
        Strength::Lock => lock::create(&user_root()?, name)?,
        Strength::Owner => lock::create_unseparated(&user_root()?, name)?,
    }
    say("created")
}

/// List objects whose rule admits more than the inherited one; 1 when any does.
fn check_area(name: &LoopName) -> Result<u32, Refusal> {
    require_entered("area check", name)?;
    let (path, mark) = service_area(name)?;
    let deviations = area_on_disk::deviations(&path, &mark)?;
    for deviation in &deviations {
        // The quoted form keeps a name with a line break on its line.
        say(format_args!(
            "{}",
            deviation.display().to_string().escape_debug()
        ))?;
    }
    Ok(u32::from(!deviations.is_empty()))
}

/// Admit `command` only inside an entry of `name` in the service strength.
pub(super) fn require_entered(command: &str, name: &LoopName) -> Result<(), Refusal> {
    let held = held::held(&user_root()?, name)?;
    require(command, Strength::Service, held).map_err(|insufficient| Refusal {
        word: Word::IdentityStrength,
        // One sentence per command; the process ends after reporting it.
        detail: format!(
            "{} requires {}, found {}",
            insufficient.command, insufficient.needed, insufficient.held
        )
        .leak(),
        os: None,
    })
}

/// Area of this user in the service strength, and the mark that it admits.
fn service_area(name: &LoopName) -> Result<(PathBuf, SidText), Refusal> {
    let endpoint = Endpoint::installed()?;
    let user = token::current_facts()?.user;
    let mark = marks(endpoint.marks, &user, name, None).loop_mark;
    Ok((area::service_area(&endpoint.data_root, &user, name), mark))
}

fn show_status(json: bool) -> Result<u32, Refusal> {
    let status = status::status(&Endpoint::installed()?)?;
    if json {
        say(status.json())
    } else {
        say(status.text())
    }
}

/// Profile folder of the user; every place of the lock strength is below it.
pub(super) fn user_root() -> Result<PathBuf, Refusal> {
    std::env::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            Refusal::with_detail(Word::Internal, "the profile folder of the user is unknown")
        })
}

/// Write one result line. The process ends without destructors, so the line is
/// flushed here.
pub(super) fn say(line: impl Display) -> Result<u32, Refusal> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|error| io_refusal(Word::OutputFailed, &error))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::{NOT_OFFERED, execute, require_offered};
    use crate::invocation::{Invocation, parse};
    use crate::refusal::{Refusal, Word};
    use std::ffi::OsString;

    /// Digest of no file, so that a setup without the refusal would end at its comparison.
    const NO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const PIPE: &str = r"\\.\pipe\superloop-entry-absent";

    fn parsed(words: &[&str]) -> Invocation {
        parse(words.iter().map(OsString::from)).expect("command")
    }

    /// The program of the entry does not exist, and the answer does not mention it.
    ///
    /// ´claim:entry:no-command-sets-up-or-enters-the-service-strength´
    /// ´test:unit:the-service-strength-is-refused-before-any-step´
    #[test]
    fn the_service_strength_is_refused_before_any_step() {
        let refused = Refusal {
            word: Word::HostUnsupported,
            detail: NOT_OFFERED,
            os: None,
        };
        assert_eq!(refused.word.status(), 2);
        for words in [
            &["setup", "--expect", NO_DIGEST][..],
            &["setup", "--expect", NO_DIGEST, "--owner", "account"],
            &["setup", "--expect", NO_DIGEST, "--answer", PIPE],
            &["service"],
            &["exposure", "example-loop"],
            &["enter", "example-loop", "--", "absent-program"],
            &["enter", "--json", "example-loop", "--", "absent-program"],
            &[
                "enter",
                "--strength",
                "service",
                "--helper",
                "example-helper",
                "example-loop",
                "--",
                "absent-program",
            ],
            &["area", "create", "example-loop"],
            &["area", "create", "example-loop", "--strength", "service"],
        ] {
            let invocation = parsed(words);
            // The decision itself comes first, so that no command runs without it.
            assert_eq!(require_offered(&invocation), Err(refused), "{words:?}");
            assert_eq!(execute(invocation), Err(refused), "{words:?}");
        }
    }

    /// ´claim:entry:a-service-of-an-earlier-build-can-be-looked-at-and-removed´
    /// ´test:unit:weaker-strengths-and-every-way-back-stay-open´
    #[test]
    fn weaker_strengths_and_every_way_back_stay_open() {
        for strength in ["lock", "owner"] {
            for words in [
                &["enter", "--strength", strength, "a", "--", "tool"][..],
                &["area", "create", "a", "--strength", strength],
                &["area", "path", "a", "--strength", strength],
            ] {
                assert_eq!(require_offered(&parsed(words)), Ok(()), "{words:?}");
            }
        }
        for words in [
            &["remove"][..],
            &["remove", "--with-areas", "--confirm", "1"],
            &["remove", "--answer", PIPE],
            &["area", "path", "a"],
            &["area", "check", "a"],
            &["area", "repair", "a"],
            &["status"],
            &["status", "--json"],
            &["sweep"],
            &["stage", PIPE],
            &["exposure-probe", "a"],
            &["exposure-idle"],
        ] {
            assert_eq!(require_offered(&parsed(words)), Ok(()), "{words:?}");
        }
    }
}
