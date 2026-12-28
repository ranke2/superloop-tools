//! Tasks that a run registers with the task scheduler of the host.
//!
//! The scheduler starts a task of the highest level with administrator rights. An entered
//! program that may register one would have a way back to these rights, whatever its own
//! token says. The entered probe, the ordinary coordinator and the elevated helper
//! therefore register the same two tasks: one of the highest level, and one of the ordinary
//! level as the lesser right. Both are switched off, have no trigger, name a probe that ends
//! at once, and are deleted right after.
//!
//! One further task of the ordinary level is started once, to show whether its process
//! carries the mark and outlives the entry.
//!
//! Every name holds the random digits of the run, so the helper finds what is left. It
//! deletes by the name alone: whoever gives such a name to another task loses only that.

use super::service::item_name;
use crate::exposure::{Answer, Point, judge_refusals};
use crate::invocation::is_lower_hexadecimal;
use crate::refusal::{Refusal, Word};
use crate::windows::exposure::powershell;
use crate::windows::wide;
use std::path::Path;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

/// Number of the step and of its point.
pub(super) const POINT: &str = "L11";
/// Who registers the two tasks; part of their names.
pub(super) const ENTRY: &str = "entry";
/// See [`ENTRY`].
pub(super) const CALLER: &str = "caller";
/// See [`ENTRY`].
pub(super) const HELPER: &str = "helper";
/// Environment entry with the program file of a task.
const TASK_PROGRAM: &str = "SUPERLOOP_ENTRY_TASK";

/// Functions of every script. The scheduler is named by its class and not by a name that
/// the registry of the user could redirect; an elevated process reads the classes of the
/// host alone. `Get-Code` gives the system value behind an error.
///
/// 3 is the logon with the token of the signed-in user, 0 an action that runs a program,
/// and 2 refuses a name that exists.
const FUNCTIONS: &str = r"$ErrorActionPreference = 'Stop';
function Get-Code($failed) { $failed.Exception.GetBaseException().HResult }
function Open-Folder {
    $script:scheduler = [Activator]::CreateInstance([Type]::GetTypeFromCLSID('0f87369f-a4e5-4cfc-bd3e-73e6154572dd'));
    $script:scheduler.Connect();
    $script:folder = $script:scheduler.GetFolder('\')
}
function New-Probe($name, $level, $enabled, $arguments) {
    Open-Folder;
    $task = $script:scheduler.NewTask(0);
    $task.Principal.UserId = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
    $task.Principal.LogonType = 3;
    $task.Principal.RunLevel = $level;
    $task.Settings.Enabled = $enabled;
    $task.Settings.DisallowStartIfOnBatteries = $false;
    $task.Settings.StopIfGoingOnBatteries = $false;
    $task.Settings.ExecutionTimeLimit = 'PT2M';
    $action = $task.Actions.Create(0);
    $action.Path = $env:SUPERLOOP_ENTRY_TASK;
    $action.Arguments = $arguments;
    $script:folder.RegisterTaskDefinition($name, $task, 2, $null, $null, 3)
}
";
/// Register and delete both tasks. One line for each level holds its name, the system value
/// of the registration and that of the deletion, which is tried after a refusal too.
const REGISTER: &str = r"foreach ($level in @('highest', 1), @('ordinary', 0)) {
    $name = 'NAME-' + $level[0];
    $made = 0; $gone = 0;
    try { $null = New-Probe $name $level[1] $false 'probe X4 0' } catch { $made = Get-Code $_ };
    try { $script:folder.DeleteTask($name, 0) } catch { $gone = Get-Code $_ };
    '{0} {1} {2}' -f $level[0], $made, $gone
}";
/// Register and start the task that says whether it is marked. One line holds the system
/// value.
const START: &str = r"$made = 0;
try { $null = (New-Probe 'NAME-started' 0 $true 'probe X7 1').Run($null) } catch { $made = Get-Code $_ };
$made";
/// Names of the tasks of every run, hidden ones included.
const LIST: &str = r"Open-Folder;
foreach ($task in $script:folder.GetTasks(1)) {
    if ($task.Name -cmatch '^STEM[0-9a-f]{8}-(entry|caller|helper)-(highest|ordinary|started)\z') { $task.Name }
}";
/// Delete one task and write the system value.
const DELETE: &str = r"$gone = 0;
try { Open-Folder; $script:folder.DeleteTask('NAME', 0) } catch { $gone = Get-Code $_ };
$gone";

/// Register the two tasks of the run `suffix` for `who` and delete them. The value goes to
/// [`judge`].
///
/// # Errors
/// Returns `program-start-failed` when the script does not reach its end.
pub(super) fn register(suffix: &str, who: &str, program: &Path) -> Result<String, Refusal> {
    let script = REGISTER.replace("NAME", &task_name(suffix, who)?);
    powershell(
        &format!("{FUNCTIONS}{script}"),
        (TASK_PROGRAM, wide::exact(program.as_os_str())?),
    )
}

/// Start `probe X7 1` of `program` through a task of the ordinary level. The helper deletes
/// the task with the other items of the run.
///
/// # Errors
/// Returns `program-start-failed`, with the system value of a refused task.
pub(super) fn start(suffix: &str, program: &Path) -> Result<(), Refusal> {
    let script = START.replace("NAME", &task_name(suffix, ENTRY)?);
    let said = powershell(
        &format!("{FUNCTIONS}{script}"),
        (TASK_PROGRAM, wide::exact(program.as_os_str())?),
    )?;
    outcome(said.trim()).ok_or(Word::ProgramStartFailed)?
}

/// Names of the tasks that this and earlier runs left.
///
/// # Errors
/// Returns `program-start-failed` when the scheduler gives no list.
pub(super) fn list() -> Result<Vec<String>, Refusal> {
    let script = LIST.replace("STEM", &item_name(""));
    let said = powershell(&format!("{FUNCTIONS}{script}"), (TASK_PROGRAM, ""))?;
    Ok(said.lines().map(str::to_owned).collect())
}

/// Delete the task `name`, which [`list`] returned. An absent one counts as deleted.
///
/// # Errors
/// Returns `program-start-failed`, with the system value of a refused deletion.
pub(super) fn delete(name: &str) -> Result<(), Refusal> {
    if suffix_of(name).is_none() {
        return Err(Word::Internal.into());
    }
    let script = DELETE.replace("NAME", name);
    let said = powershell(&format!("{FUNCTIONS}{script}"), (TASK_PROGRAM, ""))?;
    is_gone(outcome(said.trim()).ok_or(Word::ProgramStartFailed)?)
}

/// Digits of the run in the name of one of its tasks.
pub(super) fn suffix_of(name: &str) -> Option<&str> {
    let (suffix, role) = name.strip_prefix(&item_name(""))?.split_once('-')?;
    let known = role
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte == b'-');
    (is_lower_hexadecimal(suffix, 8) && known).then_some(suffix)
}

/// Start of a name. It becomes part of a script, so only the digits of a run pass.
fn task_name(suffix: &str, who: &str) -> Result<String, Refusal> {
    let name = format!("{}-{who}", item_name(suffix));
    if suffix_of(&name).is_some() {
        Ok(name)
    } else {
        Err(Word::Internal.into())
    }
}

/// Judge what [`register`] wrote, with notes for the report.
///
/// `yes` means that the task of the highest level was registered. `no` needs a refused one,
/// a registered one of the ordinary level, and no task that stays.
pub(super) fn judge(said: Result<&str, Refusal>) -> (Point, Vec<String>) {
    let point = |answer, os| Point::new(POINT, (answer, os));
    let said = match said {
        Ok(said) => said,
        Err(refusal) => return (point(Answer::Open, refusal.os), vec![refusal.to_string()]),
    };
    let lines: Vec<_> = said.lines().map(level_line).collect();
    let [
        Some(("highest", highest, highest_gone)),
        Some(("ordinary", ordinary, ordinary_gone)),
    ] = lines[..]
    else {
        let note = "the answer of the scheduler is not readable".to_owned();
        return (point(Answer::Open, None), vec![note]);
    };
    let (mut answer, mut os) = judge_refusals(&[highest], ordinary);
    let mut notes = Vec::new();
    for (level, made, gone) in [
        ("highest", highest, highest_gone),
        ("ordinary", ordinary, ordinary_gone),
    ] {
        notes.push(format!(
            "task of the {level} level: {}",
            made.map_or_else(
                |refusal| format!("refused with {:#x}", refusal.os.unwrap_or_default()),
                |()| "registered".to_owned(),
            )
        ));
        if let Err(refusal) = is_gone(gone) {
            notes.push(format!(
                "task of the {level} level: not deleted at once, {:#x}",
                refusal.os.unwrap_or_default()
            ));
            if answer == Answer::No {
                (answer, os) = (Answer::Open, refusal.os);
            }
        }
    }
    (point(answer, os), notes)
}

/// Level, registration and deletion of one line.
#[expect(clippy::type_complexity, reason = "one line has three words")]
fn level_line(line: &str) -> Option<(&str, Result<(), Refusal>, Result<(), Refusal>)> {
    let mut words = line.split(' ');
    let level = words.next()?;
    let made = outcome(words.next()?)?;
    let gone = outcome(words.next()?)?;
    words.next().is_none().then_some((level, made, gone))
}

/// Outcome behind a system value of a script, which writes it as a signed number. One that
/// stands for a Win32 error becomes that error.
fn outcome(text: &str) -> Option<Result<(), Refusal>> {
    let code = text.parse::<i32>().ok()?.cast_unsigned();
    Some(match code {
        0 => Ok(()),
        _ => Err(Refusal::with_os(
            Word::ProgramStartFailed,
            if code >> 16 == 0x8007 {
                code & 0xffff
            } else {
                code
            },
        )),
    })
}

/// A task that does not exist is gone too.
fn is_gone(deleted: Result<(), Refusal>) -> Result<(), Refusal> {
    match deleted {
        Err(refusal) if refusal.os == Some(ERROR_FILE_NOT_FOUND) => Ok(()),
        _ => deleted,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Answer, CALLER, DELETE, ENTRY, FUNCTIONS, HELPER, LIST, REGISTER, START, TASK_PROGRAM,
        delete, judge, outcome, suffix_of, task_name,
    };
    use crate::refusal::{Refusal, Word};
    use crate::windows::exposure::powershell;

    /// `0x80070005` and `0x80070002` as the scripts write them.
    const DENIED: &str = "-2147024891";
    const ABSENT: &str = "-2147024894";

    /// The answers are invented; no test asks the scheduler.
    ///
    /// ´claim:entry:only-a-refused-highest-task-beside-an-ordinary-one-is-a-no´
    /// ´test:unit:task-answers-are-judged-by-level-and-deletion´
    #[test]
    fn task_answers_are_judged_by_level_and_deletion() {
        let judged = |text: &str| {
            let point = judge(Ok(text)).0;
            (point.answer, point.os)
        };
        let lines =
            |highest: &str, ordinary: &str| format!("highest {highest}\nordinary {ordinary}\n");
        let refused = format!("{DENIED} {ABSENT}");
        for (highest, ordinary, expected) in [
            (refused.as_str(), "0 0", (Answer::No, Some(5))),
            ("0 0", "0 0", (Answer::Yes, None)),
            // A task of the highest level that stays is still an exposure.
            (&format!("0 {DENIED}"), "0 0", (Answer::Yes, None)),
            ("0 0", &refused, (Answer::Yes, Some(5))),
            // Without the lesser right the refusal shows nothing.
            (&refused, &refused, (Answer::Open, Some(5))),
            // Another failure than a denial is no refusal.
            (
                &format!("{ABSENT} {ABSENT}"),
                "0 0",
                (Answer::Open, Some(2)),
            ),
            // A failed deletion leaves the point open.
            (&refused, &format!("0 {DENIED}"), (Answer::Open, Some(5))),
            (
                &format!("{DENIED} {DENIED}"),
                "0 0",
                (Answer::Open, Some(5)),
            ),
        ] {
            let text = lines(highest, ordinary);
            assert_eq!(judged(&text), expected, "{text}");
        }
        let whole = lines(&refused, "0 0");
        for text in [
            "",
            "highest 0 0\n",
            &whole.replace("highest", "other"),
            &format!("{whole}{whole}"),
            &whole.replace("0 0", "0"),
            &whole.replace("0 0", "0 0 0"),
            &whole.replace("0 0", "registered 0"),
        ] {
            assert_eq!(judged(text), (Answer::Open, None), "{text}");
        }
        let refusal = Refusal::with_os(Word::ProgramStartFailed, 7);
        let (point, notes) = judge(Err(refusal));
        assert_eq!((point.answer, point.os), (Answer::Open, Some(7)));
        assert_eq!(notes, [refusal.to_string()]);
    }

    /// ´test:unit:task-notes-name-each-level-and-a-task-that-stays´
    #[test]
    fn task_notes_name_each_level_and_a_task_that_stays() {
        let text = format!("highest {DENIED} {ABSENT}\nordinary 0 {DENIED}\n");
        assert_eq!(
            judge(Ok(&text)).1,
            [
                "task of the highest level: refused with 0x5",
                "task of the ordinary level: registered",
                "task of the ordinary level: not deleted at once, 0x5",
            ]
        );
        let other = outcome("-2146233087").expect("value").expect_err("failure");
        assert_eq!(other.os, Some(0x8013_1501));
    }

    /// ´claim:entry:only-the-name-of-a-task-of-a-run-reaches-a-script´
    /// ´test:unit:task-names-hold-only-the-digits-of-a-run´
    #[test]
    fn task_names_hold_only_the_digits_of_a_run() {
        for who in [ENTRY, CALLER, HELPER] {
            let name = task_name("0123abcd", who).expect("name");
            assert_eq!(name, format!("superloop-entry-measure-0123abcd-{who}"));
            assert_eq!(suffix_of(&format!("{name}-highest")), Some("0123abcd"));
        }
        for suffix in ["", "0123ABCD", "0123abc", "0123abcd1", "'; exit '"] {
            assert!(task_name(suffix, ENTRY).is_err(), "{suffix}");
        }
        for name in [
            "superloop-entry-measure-0123abcd",
            "superloop-entry-measure-0123abcd-entry'",
            "superloop-entry-0123abcd-entry",
            "other",
        ] {
            assert_eq!(suffix_of(name), None, "{name}");
            // Refused before a script starts.
            assert_eq!(delete(name).expect_err("name").word, Word::Internal);
        }
    }

    /// The parser of the system reads the scripts and runs none of them.
    ///
    /// ´test:unit:task-scripts-are-readable-for-the-powershell-of-the-system´
    #[test]
    fn task_scripts_are_readable_for_the_powershell_of_the_system() {
        let parse = |script: &str| {
            powershell(
                "$found = $null; $null = [Management.Automation.Language.Parser]::ParseInput($env:SUPERLOOP_ENTRY_TASK, [ref]$null, [ref]$found); $found.Count",
                (TASK_PROGRAM, script),
            )
            .map(|said| said.trim().to_owned())
        };
        for script in [REGISTER, START, LIST, DELETE] {
            assert_eq!(parse(&format!("{FUNCTIONS}{script}")).as_deref(), Ok("0"));
        }
        assert_ne!(parse("try {").as_deref(), Ok("0"));
    }
}
