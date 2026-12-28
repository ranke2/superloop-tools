//! Steps, findings and report of the measuring program, as plain values.

use crate::invocation::{Given, digest, is_lower_hexadecimal, local_pipe, texts, whole_number};
use crate::refusal::{Refusal, Word};
use crate::wire::{MESSAGE_MAX, Members, VERSION};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

/// Fixed list of steps that the coordinator may order. No step carries a path, a
/// program or a SID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Attest without the impersonation privilege.
    X1,
    /// Log on without a password.
    M1,
    /// Offer additional groups to the logon.
    M2,
    /// Compare the mirrored token with the caller.
    M3,
    /// Start the stage in the session of the caller.
    M4a,
    /// Pass streams and exit values.
    M4b,
    /// Share the console.
    M4c,
    /// End the tree with the caller or the stage.
    M4d,
    /// Start with the caller as parent; information only.
    M4e,
    /// List what the entered process lacks.
    M5,
    /// Try to break the area.
    X2,
    /// Refuse wrong callers.
    X3,
    /// Measure durations and leftovers.
    X4,
    /// Leave the job through a broker; information only.
    X5,
    /// Try every way back to administrator rights; one probe answers `L1` to `L4`
    /// and `L10`.
    L1,
    /// Right to create services, from the probe of `L1`.
    L2,
    /// Administrative shares, from the probe of `L1`.
    L3,
    /// Token of a process of the management service, from the probe of `L1`.
    L4,
    /// Linked token, from the probe of `L1`.
    L10,
    /// Register a task that the scheduler would start with administrator rights.
    L11,
    /// Ask the shared platform layer about the entry.
    L5,
    /// Look at the mark in weaker copies of the token; information only.
    L6,
    /// Open the process that started the probe; information only.
    L9,
    /// Leave a file whose rule names the account in the area; information only.
    X6,
    /// Start a process through a task of the ordinary level; information only.
    X7,
    /// Try spellings and ways that the exposure check leaves out; information only.
    X8,
    /// Ask the person for administrator rights, only on request; information only.
    X9,
    /// End the measuring service without a warning.
    L7,
    /// Read the value back that the caller protected before the run.
    L8,
    /// Admit one more connecting process; no rule is waived for it.
    AdmitCaller {
        /// Child of the coordinator.
        process_id: u32,
    },
    /// End the measuring service.
    Finish,
}

/// Command form of the measuring program.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MeasureInvocation {
    /// `run --report FILE --expect SHA256 [--ask-elevation]`
    Run {
        /// Markdown report; the same values go beside it as JSON.
        report: PathBuf,
        /// Expected digest of the program file.
        expect: String,
        /// Whether an entered program asks the person for administrator rights too.
        ask_elevation: bool,
    },
    /// `value --file FILE`
    Value {
        /// Protected test value that an earlier run left beside its report.
        file: PathBuf,
    },
    /// `clean --expect SHA256`
    Clean {
        /// Expected digest of the program file.
        expect: String,
    },
    /// `host CHANNEL SUFFIX SHA256`, elevated and internal.
    Host {
        /// Pipe of the coordinator.
        channel: String,
        /// Eight hexadecimal digits that name everything of this run.
        suffix: String,
        /// Expected digest of the program file.
        expect: String,
    },
    /// `service SUFFIX PROCESS STAMP SESSION`, internal.
    Service {
        /// Suffix of this run.
        suffix: String,
        /// Process of the coordinator.
        process_id: u32,
        /// Creation time of that process.
        stamp: u64,
        /// Logon session of that process.
        logon_session: u64,
    },
    /// `stage PIPE`, the same function as in the main program.
    Stage {
        /// Name of the stage pipe.
        pipe: String,
    },
    /// `caller SUFFIX STEP CASE`, internal.
    Caller {
        /// Suffix of this run.
        suffix: String,
        /// Step the caller serves.
        step: Step,
        /// Index into the fixed cases of the step.
        case: u32,
    },
    /// `probe STEP CASE`, the program inside the entry.
    Probe {
        /// Step the probe serves.
        step: Step,
        /// Index into the fixed cases of the step.
        case: u32,
    },
}

/// Answer of one step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The assumption holds.
    Yes,
    /// The assumption does not hold.
    No,
    /// An earlier answer ended the run.
    NotReached,
    /// The step answers no yes-or-no question.
    Information,
}

/// Result line of one question.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    /// Number of the step, with a suffix for one of several questions.
    pub number: String,
    /// Question in one sentence.
    pub question: String,
    /// Answer.
    pub outcome: Outcome,
    /// Observed values with role names, never with SIDs, accounts or paths.
    pub notes: Vec<String>,
    /// System value behind a negative answer.
    pub os: Option<u32>,
    /// Duration of the step.
    pub duration: Duration,
}

/// Row of the token comparison.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenRow {
    /// Role name of the SID or property.
    pub role: String,
    /// Value at the caller.
    pub caller: String,
    /// Value after the logon.
    pub fresh: String,
    /// Value after the mirroring.
    pub result: String,
}

/// Complete report of one run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    /// Windows version with build and revision.
    pub host: String,
    /// Version of the measuring program.
    pub program: String,
    /// Source commit that the build recorded, or `unrecorded`.
    pub commit: String,
    /// SHA-256 digest of the measuring program.
    pub digest: String,
    /// Findings in their order.
    pub findings: Vec<Finding>,
    /// Token comparison.
    pub token: Vec<TokenRow>,
    /// Items the run removed.
    pub removed: Vec<String>,
    /// Items that remain.
    pub remaining: Vec<String>,
    /// Items that the run leaves on purpose.
    pub kept: Vec<String>,
    /// Consequences for forms, admitted absences and the console.
    pub consequences: Vec<String>,
}

/// Steps without a value, in the order of a run, with their only spelling.
const STEPS: [(Step, &str); 30] = [
    (Step::X1, "X1"),
    (Step::M1, "M1"),
    (Step::M2, "M2"),
    (Step::M3, "M3"),
    (Step::M4a, "M4a"),
    (Step::M4b, "M4b"),
    (Step::M4c, "M4c"),
    (Step::M4d, "M4d"),
    (Step::M4e, "M4e"),
    (Step::M5, "M5"),
    (Step::X2, "X2"),
    (Step::X3, "X3"),
    (Step::X4, "X4"),
    (Step::X5, "X5"),
    (Step::L1, "L1"),
    (Step::L2, "L2"),
    (Step::L3, "L3"),
    (Step::L4, "L4"),
    (Step::L10, "L10"),
    (Step::L11, "L11"),
    (Step::L5, "L5"),
    (Step::L6, "L6"),
    (Step::L9, "L9"),
    (Step::X6, "X6"),
    (Step::X7, "X7"),
    (Step::X8, "X8"),
    (Step::X9, "X9"),
    (Step::L7, "L7"),
    (Step::L8, "L8"),
    (Step::Finish, "finish"),
];
/// Start of the spelling of [`Step::AdmitCaller`]; the process number follows.
const ADMIT: &str = "admit-caller:";
/// Steps whose failure rules the service strength out.
///
/// The verdict of a step is the finding with exactly its number. A finding with
/// a suffix, such as `M3-N11`, answers one of its questions.
pub const REQUIRED: [&str; 15] = [
    "M1", "M2", "M3", "M4a", "M4d", "X2", "X3", "L1", "L2", "L3", "L4", "L10", "L11", "L7", "L8",
];
/// Steps whose failure or absence is a limit of a usable service strength.
const LIMITING: [&str; 8] = ["X1", "M4b", "M4c", "M5", "X4", "L5", "L6", "L9"];
/// Option of `run` for the step `X9`, in which the person sees a question of Windows.
const ASK_ELEVATION: &str = "--ask-elevation";
/// Hexadecimal digits in the suffix of a run.
const SUFFIX_DIGITS: usize = 8;

/// Parse the arguments after the program name.
///
/// # Errors
/// Returns `usage` or `name-not-representable`.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<MeasureInvocation, Refusal> {
    let mut words = texts(arguments)?.into_iter();
    let command = words.next().ok_or(Word::Usage)?;
    let valued: &[&str] = match command.as_str() {
        "run" => &["--report", "--expect"],
        "clean" => &["--expect"],
        "value" => &["--file"],
        _ => &[],
    };
    let flags: &[&str] = if command == "run" {
        &[ASK_ELEVATION]
    } else {
        &[]
    };
    let mut given = Given::scan(words.collect(), valued, flags)?;
    match command.as_str() {
        "run" => {
            let report = given.take("--report").ok_or(Word::Usage)?.into();
            let expect = digest(given.take("--expect").ok_or(Word::Usage)?)?;
            let ask_elevation = given.take(ASK_ELEVATION).is_some();
            let [] = given.positional()?;
            Ok(MeasureInvocation::Run {
                report,
                expect,
                ask_elevation,
            })
        }
        "clean" => {
            let expect = digest(given.take("--expect").ok_or(Word::Usage)?)?;
            let [] = given.positional()?;
            Ok(MeasureInvocation::Clean { expect })
        }
        "value" => {
            let file = given.take("--file").ok_or(Word::Usage)?.into();
            let [] = given.positional()?;
            Ok(MeasureInvocation::Value { file })
        }
        "host" => {
            let [channel, suffix, expect] = given.positional()?;
            Ok(MeasureInvocation::Host {
                channel: local_pipe(channel)?,
                suffix: run_suffix(suffix)?,
                expect: digest(expect)?,
            })
        }
        "service" => {
            let [suffix, process_id, stamp, logon_session] = given.positional()?;
            Ok(MeasureInvocation::Service {
                suffix: run_suffix(suffix)?,
                process_id: whole_number(&process_id)?,
                stamp: whole_number(&stamp)?,
                logon_session: whole_number(&logon_session)?,
            })
        }
        "stage" => {
            let [pipe] = given.positional()?;
            Ok(MeasureInvocation::Stage {
                pipe: local_pipe(pipe)?,
            })
        }
        "caller" => {
            let [suffix, step, case] = given.positional()?;
            Ok(MeasureInvocation::Caller {
                suffix: run_suffix(suffix)?,
                step: parse_step(&step).map_err(|_| Word::Usage)?,
                case: whole_number(&case)?,
            })
        }
        "probe" => {
            let [step, case] = given.positional()?;
            Ok(MeasureInvocation::Probe {
                step: parse_step(&step).map_err(|_| Word::Usage)?,
                case: whole_number(&case)?,
            })
        }
        _ => Err(Word::Usage.into()),
    }
}

/// Admit the suffix that names every item of one run. It becomes part of names
/// that are deleted later, so no other text passes.
fn run_suffix(text: String) -> Result<String, Refusal> {
    if is_lower_hexadecimal(&text, SUFFIX_DIGITS) {
        Ok(text)
    } else {
        Err(Word::Usage.into())
    }
}

/// Write a step as one message or argument.
///
/// # Errors
/// Returns `internal` when the text cannot be formed.
pub fn encode_step(step: Step) -> Result<String, Refusal> {
    match step {
        Step::AdmitCaller { process_id: 0 } => Err(Word::Internal.into()),
        Step::AdmitCaller { process_id } => Ok(format!("{ADMIT}{process_id}")),
        _ => STEPS
            .iter()
            .find(|(known, _)| *known == step)
            .map(|(_, text)| (*text).to_owned())
            .ok_or_else(|| Word::Internal.into()),
    }
}

/// Read a step.
///
/// # Errors
/// Returns `request-malformed` for every text outside the fixed list.
pub fn parse_step(text: &str) -> Result<Step, Refusal> {
    if let Some(number) = text.strip_prefix(ADMIT) {
        return whole_number(number)
            .ok()
            .filter(|process_id| *process_id != 0)
            .map(|process_id| Step::AdmitCaller { process_id })
            .ok_or_else(|| Word::RequestMalformed.into());
    }
    STEPS
        .iter()
        .find(|(_, known)| *known == text)
        .map(|(step, _)| *step)
        .ok_or_else(|| Word::RequestMalformed.into())
}

impl Outcome {
    /// Every answer, for reading one back.
    const ALL: [Self; 4] = [Self::Yes, Self::No, Self::NotReached, Self::Information];

    /// Text in messages and in the report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::NotReached => "not reached",
            Self::Information => "information",
        }
    }
}

/// Write findings as one message between the parts of a run.
///
/// # Errors
/// Returns `request-too-large` beyond [`crate::wire::MESSAGE_MAX`].
pub fn encode_findings(findings: &[Finding]) -> Result<Vec<u8>, Refusal> {
    let bytes = json!({"v": VERSION, "findings": findings_value(findings)})
        .to_string()
        .into_bytes();
    if bytes.len() > MESSAGE_MAX {
        return Err(Word::RequestTooLarge.into());
    }
    Ok(bytes)
}

fn findings_value(findings: &[Finding]) -> Value {
    findings
        .iter()
        .map(|finding| {
            json!({
                "number": finding.number,
                "question": finding.question,
                "outcome": finding.outcome.as_str(),
                "notes": finding.notes,
                "os": finding.os,
                "seconds": finding.duration.as_secs(),
                "nanoseconds": finding.duration.subsec_nanos(),
            })
        })
        .collect()
}

/// Read findings from another part of the run.
///
/// # Errors
/// Returns `request-malformed` for any other content.
pub fn parse_findings(bytes: &[u8]) -> Result<Vec<Finding>, Refusal> {
    let word = Word::RequestMalformed;
    let mut members = Members::parse(bytes, MESSAGE_MAX, word)?;
    members.version(word)?;
    let findings = members.list("findings")?;
    members.finish()?;
    findings
        .into_iter()
        .map(|value| {
            let mut members = Members::of(value, word)?;
            let outcome = members.text("outcome")?;
            let nanoseconds = members.number::<u32>("nanoseconds")?;
            if nanoseconds >= 1_000_000_000 {
                return Err(word.into());
            }
            let finding = Finding {
                number: members.text("number")?,
                question: members.text("question")?,
                outcome: Outcome::ALL
                    .into_iter()
                    .find(|known| known.as_str() == outcome)
                    .ok_or(word)?,
                notes: members.texts("notes")?,
                os: members.number_or_null("os")?,
                duration: Duration::new(members.number("seconds")?, nanoseconds),
            };
            members.finish()?;
            Ok(finding)
        })
        .collect()
}

/// Result of a run in one sentence: `service stage usable`, `usable with limits`
/// or `not usable: NUMBER` with the first required step that is not affirmed.
///
/// A required step without its own `yes` counts as not affirmed, so an
/// incomplete run never reads as usable. A negative part of a required step
/// counts against it too, except the alternatives that `M2` and `M4a` try one after
/// the other.
#[must_use]
pub fn result_sentence(findings: &[Finding]) -> String {
    let negative = |finding: &Finding| matches!(finding.outcome, Outcome::No | Outcome::NotReached);
    let affirmed = |step: &str| {
        let (verdicts, parts): (Vec<_>, Vec<_>) = findings
            .iter()
            .filter(|finding| belongs_to(finding, step))
            .partition(|finding| finding.number == step);
        !verdicts.is_empty()
            && verdicts
                .iter()
                .all(|finding| finding.outcome == Outcome::Yes)
            && (matches!(step, "M2" | "M4a") || !parts.into_iter().any(negative))
    };
    if let Some(number) = REQUIRED.into_iter().find(|number| !affirmed(number)) {
        return format!("not usable: {number}");
    }
    let limited = findings.iter().any(negative)
        || LIMITING
            .into_iter()
            .any(|step| !findings.iter().any(|finding| belongs_to(finding, step)));
    if limited {
        "usable with limits".to_owned()
    } else {
        "service stage usable".to_owned()
    }
}

/// Whether a finding is the verdict of `step` or one of its parts.
fn belongs_to(finding: &Finding, step: &str) -> bool {
    finding
        .number
        .strip_prefix(step)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
}

/// Whether `text` contains the start of a SID in any case.
fn contains_sid(text: &str) -> bool {
    text.as_bytes()
        .windows(5)
        .any(|part| part[..4].eq_ignore_ascii_case(b"S-1-") && part[4].is_ascii_digit())
}

/// Pass a finished text on only when no value brought a SID into it.
fn without_sid(text: String) -> Result<String, Refusal> {
    if contains_sid(&text) {
        return Err(Refusal::with_detail(
            Word::ReportFailed,
            "a value of the report contains a SID",
        ));
    }
    Ok(text)
}

/// Value as plain text on one line of Markdown and inside a table cell.
fn cell(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            plain.push(' ');
            continue;
        }
        if matches!(character, '\\' | '|' | '`' | '*' | '_' | '<' | '[' | '#') {
            plain.push('\\');
        }
        plain.push(character);
    }
    plain
}

/// Render the report as Markdown, headed by one sentence with the result.
///
/// # Errors
/// Returns `report-failed` when a value contains a SID.
pub fn render_markdown(report: &Report) -> Result<String, Refusal> {
    let mut text = format!(
        "# {}\n\n- Windows: {}\n- Program: {}\n- Commit: {}\n- SHA-256 of the program: {}\n\n\
         ## Findings\n\n\
         | Number | Question | Result | System value | Duration | Observed |\n\
         |---|---|---|---|---|---|\n",
        result_sentence(&report.findings),
        cell(&report.host),
        cell(&report.program),
        cell(&report.commit),
        cell(&report.digest),
    );
    let failed = |_| Refusal::from(Word::ReportFailed);
    for finding in &report.findings {
        writeln!(
            text,
            "| {} | {} | {} | {} | {:.1} ms | {} |",
            cell(&finding.number),
            cell(&finding.question),
            finding.outcome.as_str(),
            finding
                .os
                .map_or_else(String::new, |code| format!("{code:#x}")),
            finding.duration.as_secs_f64() * 1000.0,
            cell(&finding.notes.join("; ")),
        )
        .map_err(failed)?;
    }
    text.push_str(
        "\n## Token comparison\n\n\
         | Role | Caller | After logon | After mirroring |\n|---|---|---|---|\n",
    );
    for row in &report.token {
        writeln!(
            text,
            "| {} | {} | {} | {} |",
            cell(&row.role),
            cell(&row.caller),
            cell(&row.fresh),
            cell(&row.result),
        )
        .map_err(failed)?;
    }
    for (title, items) in [
        ("Removed items", &report.removed),
        ("Remaining items", &report.remaining),
        ("Kept items", &report.kept),
        ("Consequences", &report.consequences),
    ] {
        write!(text, "\n## {title}\n\n").map_err(failed)?;
        if items.is_empty() {
            text.push_str("None.\n");
        }
        for item in items {
            writeln!(text, "- {}", cell(item)).map_err(failed)?;
        }
    }
    without_sid(text)
}

/// Render the same values as JSON.
///
/// # Errors
/// Returns `report-failed` when a value contains a SID.
pub fn render_json(report: &Report) -> Result<String, Refusal> {
    let token: Value = report
        .token
        .iter()
        .map(|row| {
            json!({
                "role": row.role,
                "caller": row.caller,
                "fresh": row.fresh,
                "result": row.result,
            })
        })
        .collect();
    let record = json!({
        "v": VERSION,
        "result": result_sentence(&report.findings),
        "host": report.host,
        "program": report.program,
        "commit": report.commit,
        "digest": report.digest,
        "findings": findings_value(&report.findings),
        "token": token,
        "removed": report.removed,
        "remaining": report.remaining,
        "kept": report.kept,
        "consequences": report.consequences,
    });
    without_sid(format!("{record:#}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PIPE: &str = r"\\.\pipe\example";

    fn run(words: &[&str]) -> Result<MeasureInvocation, Refusal> {
        parse(words.iter().map(OsString::from))
    }

    fn finding(number: &str, outcome: Outcome) -> Finding {
        Finding {
            number: number.to_owned(),
            question: "Does it hold?".to_owned(),
            outcome,
            notes: vec!["loop mark: active".to_owned()],
            os: Some(5),
            duration: Duration::new(1, 500_000_000),
        }
    }

    /// Findings of a run in which every assumption holds.
    fn complete() -> Vec<Finding> {
        REQUIRED
            .into_iter()
            .chain(LIMITING)
            .map(|number| finding(number, Outcome::Yes))
            .collect()
    }

    fn report() -> Report {
        Report {
            host: "Windows 11".to_owned(),
            program: "1.2.3".to_owned(),
            commit: "unrecorded".to_owned(),
            digest: DIGEST.to_owned(),
            findings: complete(),
            token: vec![TokenRow {
                role: "administrators".to_owned(),
                caller: "deny only".to_owned(),
                fresh: "active".to_owned(),
                result: "deny only".to_owned(),
            }],
            removed: vec!["service".to_owned()],
            remaining: Vec::new(),
            kept: vec!["test value".to_owned()],
            consequences: vec!["mark form K1".to_owned()],
        }
    }

    /// ´test:unit:measuring-commands-have-one-form´
    #[test]
    fn measuring_commands_have_one_form() {
        let suffix = "0123abcd".to_owned();
        for (words, invocation) in [
            (
                &["run", "--report", "report.md", "--expect", DIGEST][..],
                MeasureInvocation::Run {
                    report: "report.md".into(),
                    expect: DIGEST.to_owned(),
                    ask_elevation: false,
                },
            ),
            (
                &["clean", "--expect", DIGEST],
                MeasureInvocation::Clean {
                    expect: DIGEST.to_owned(),
                },
            ),
            (
                &["value", "--file", "report.value"],
                MeasureInvocation::Value {
                    file: "report.value".into(),
                },
            ),
            (
                &["host", PIPE, "0123abcd", DIGEST],
                MeasureInvocation::Host {
                    channel: PIPE.to_owned(),
                    suffix: suffix.clone(),
                    expect: DIGEST.to_owned(),
                },
            ),
            (
                &["service", "0123abcd", "12", "18446744073709551615", "7"],
                MeasureInvocation::Service {
                    suffix: suffix.clone(),
                    process_id: 12,
                    stamp: u64::MAX,
                    logon_session: 7,
                },
            ),
            (
                &["stage", PIPE],
                MeasureInvocation::Stage {
                    pipe: PIPE.to_owned(),
                },
            ),
            (
                &["caller", "0123abcd", "X3", "2"],
                MeasureInvocation::Caller {
                    suffix,
                    step: Step::X3,
                    case: 2,
                },
            ),
            (
                &["probe", "M4b", "0"],
                MeasureInvocation::Probe {
                    step: Step::M4b,
                    case: 0,
                },
            ),
        ] {
            assert_eq!(run(words), Ok(invocation), "{words:?}");
        }
        for words in [
            &[][..],
            &["run"],
            &["run", "--report", "report.md"],
            &["run", "--expect", DIGEST],
            &["run", "--report", "a", "--expect", "0"],
            &["clean"],
            &["clean", "--expect", "0"],
            &["clean", "--expect", DIGEST, "extra"],
            &["clean", "--report", "a", "--expect", DIGEST],
            &["value"],
            &["value", "report.value"],
            &["value", "--file", "report.value", "extra"],
            &["host", PIPE, "0123ABCD", DIGEST],
            &["host", PIPE, r"..\abcde", DIGEST],
            &["host", r"\\server\pipe\example", "0123abcd", DIGEST],
            &["service", "0123abcd", "-1", "2", "3"],
            &["service", "0123abcd", "4294967296", "2", "3"],
            &["caller", "0123abcd", "x3", "2"],
            &["probe", "M9", "0"],
            &["probe", "M4b"],
        ] {
            assert_eq!(run(words).expect_err("refusal").word, Word::Usage);
        }
    }

    /// ´claim:entry:only-an-own-option-orders-the-question-from-inside-the-entry´
    /// ´test:unit:question-for-rights-has-an-option-of-run-alone´
    #[test]
    fn question_for_rights_has_an_option_of_run_alone() {
        let words = ["run", "--report", "report.md", "--expect", DIGEST];
        for (option, asked) in [(None, false), (Some(ASK_ELEVATION), true)] {
            let words: Vec<_> = words.into_iter().chain(option).collect();
            let expected = MeasureInvocation::Run {
                report: "report.md".into(),
                expect: DIGEST.to_owned(),
                ask_elevation: asked,
            };
            assert_eq!(run(&words), Ok(expected));
        }
        for words in [
            &["clean", "--expect", DIGEST, ASK_ELEVATION][..],
            &["value", "--file", "report.value", ASK_ELEVATION],
        ] {
            assert_eq!(run(words).expect_err("option").word, Word::Usage);
        }
    }

    /// ´test:unit:steps-are-a-fixed-list´
    #[test]
    fn steps_are_a_fixed_list() {
        let admit = Step::AdmitCaller { process_id: 4321 };
        for step in STEPS.iter().map(|(step, _)| *step).chain([admit]) {
            let text = encode_step(step).expect("text");
            assert_eq!(parse_step(&text), Ok(step));
        }
        assert!(encode_step(Step::AdmitCaller { process_id: 0 }).is_err());
        for text in [
            "",
            "m1",
            "M1 ",
            "M4",
            "admit-caller:",
            "admit-caller:0",
            "admit-caller:01",
            "admit-caller:4294967296",
            "admit-caller:1 2",
        ] {
            let refused = parse_step(text).expect_err("refusal");
            assert_eq!(refused.word, Word::RequestMalformed, "{text}");
        }
    }

    /// ´test:unit:findings-round-trip-and-refuse-other-content´
    #[test]
    fn findings_round_trip_and_refuse_other_content() {
        let mut findings: Vec<_> = Outcome::ALL
            .into_iter()
            .map(|outcome| finding("M3-N11", outcome))
            .collect();
        findings[0].os = None;
        findings[0].duration = Duration::MAX;
        let bytes = encode_findings(&findings).expect("bytes");
        assert_eq!(parse_findings(&bytes), Ok(findings));
        assert_eq!(
            parse_findings(&encode_findings(&[]).expect("bytes")),
            Ok(Vec::new())
        );
        let one = encode_findings(&[finding("M1", Outcome::Yes)]).expect("bytes");
        let one = String::from_utf8(one).expect("text");
        for (from, to) in [
            ("\"yes\"", "\"maybe\""),
            ("500000000", "1000000000"),
            ("\"os\":5", "\"os\":-5"),
            ("\"os\":5", "\"os\":5,\"os\":5"),
            ("\"os\":5", "\"os\":5,\"path\":\"x\""),
            ("\"v\":1", "\"v\":2"),
        ] {
            assert!(one.contains(from), "{from}");
            let refused = parse_findings(one.replacen(from, to, 1).as_bytes());
            assert_eq!(
                refused.expect_err("refusal").word,
                Word::RequestMalformed,
                "{to}"
            );
        }
        let mut large = finding("M1", Outcome::Yes);
        large.notes = vec!["a".repeat(MESSAGE_MAX)];
        let refused = encode_findings(&[large]).expect_err("size");
        assert_eq!(refused.word, Word::RequestTooLarge);
    }

    /// ´claim:entry:each-single-gap-on-the-way-back-to-rights-rules-the-service-out´
    /// ´test:unit:every-new-point-alone-ends-in-not-usable´
    #[test]
    fn every_new_point_alone_ends_in_not_usable() {
        for number in ["L1", "L2", "L3", "L4", "L7", "L8", "L10", "L11"] {
            let expected = format!("not usable: {number}");
            let without: Vec<_> = complete()
                .into_iter()
                .filter(|finding| finding.number != number)
                .collect();
            assert_eq!(without.len(), complete().len() - 1);
            assert_eq!(result_sentence(&without), expected, "absent");
            for outcome in [Outcome::No, Outcome::NotReached] {
                let mut findings = without.clone();
                findings.push(finding(number, outcome));
                assert_eq!(result_sentence(&findings), expected, "{outcome:?}");
                // A failed part or counterpart leaves the point open beside its verdict.
                let mut findings = complete();
                findings.push(finding(&format!("{number}-counterpart"), outcome));
                assert_eq!(result_sentence(&findings), expected, "{outcome:?}");
            }
        }
    }

    /// ´test:unit:result-is-usable-only-with-every-required-answer´
    #[test]
    fn result_is_usable_only_with_every_required_answer() {
        assert_eq!(result_sentence(&complete()), "service stage usable");
        assert_eq!(result_sentence(&[]), "not usable: M1");
        for number in REQUIRED {
            let expected = format!("not usable: {number}");
            let mut findings = complete();
            findings.push(finding(number, Outcome::No));
            assert_eq!(result_sentence(&findings), expected);
            findings.retain(|finding| finding.number != number);
            assert_eq!(result_sentence(&findings), expected);
            findings.push(finding(&format!("{number}-part"), Outcome::Yes));
            assert_eq!(result_sentence(&findings), expected);
            for outcome in [Outcome::No, Outcome::NotReached, Outcome::Information] {
                let mut findings = findings.clone();
                findings.push(finding(number, outcome));
                assert_eq!(result_sentence(&findings), expected);
            }
        }
        for number in LIMITING {
            let mut findings = complete();
            findings.retain(|finding| finding.number != number);
            assert_eq!(result_sentence(&findings), "usable with limits");
            findings.push(finding(&format!("{number}-part"), Outcome::Information));
            assert_eq!(result_sentence(&findings), "service stage usable");
            findings.push(finding(number, Outcome::No));
            assert_eq!(result_sentence(&findings), "usable with limits");
        }
        for (part, expected) in [
            ("M2-K1", "usable with limits"),
            ("M3-N11", "not usable: M3"),
            ("M3-N15", "not usable: M3"),
            ("M4a-J1", "usable with limits"),
            ("M3-N1", "not usable: M3"),
            ("M4d-stage", "not usable: M4d"),
            ("X3-elevated", "not usable: X3"),
        ] {
            let mut findings = complete();
            findings.push(finding(part, Outcome::No));
            assert_eq!(result_sentence(&findings), expected, "{part}");
        }
    }

    /// ´test:unit:report-shows-the-same-values-twice´
    #[test]
    fn report_shows_the_same_values_twice() {
        let mut report = report();
        report.findings[0].question = "a|b\nc".to_owned();
        let text = render_markdown(&report).expect("Markdown");
        assert!(text.starts_with("# service stage usable\n"));
        assert!(
            text.contains("| M1 | a\\|b c | yes | 0x5 | 1500.0 ms | loop mark: active |\n"),
            "{text}"
        );
        assert!(text.contains("| administrators | deny only | active | deny only |\n"));
        assert!(text.contains("## Remaining items\n\nNone.\n"));
        assert!(text.contains("## Kept items\n\n- test value\n"));
        assert!(text.contains(&format!(
            "- Windows: Windows 11\n- Program: 1.2.3\n- Commit: unrecorded\n\
             - SHA-256 of the program: {DIGEST}\n"
        )));
        let record: Value =
            serde_json::from_str(&render_json(&report).expect("JSON")).expect("record");
        assert_eq!(record["result"], "service stage usable");
        assert_eq!(record["findings"][0]["question"], "a|b\nc");
        assert_eq!(record["findings"][0]["seconds"], 1);
        assert_eq!(record["token"][0]["role"], "administrators");
        assert_eq!(record["commit"], "unrecorded");
        assert_eq!(record["digest"], DIGEST);
        assert_eq!(record["kept"][0], "test value");
    }

    /// ´test:unit:report-refuses-a-sid-in-any-value´
    #[test]
    fn report_refuses_a_sid_in_any_value() {
        type Place = fn(&mut Report) -> &mut String;
        let places: [Place; 16] = [
            |report| &mut report.host,
            |report| &mut report.program,
            |report| &mut report.commit,
            |report| &mut report.digest,
            |report| &mut report.kept[0],
            |report| &mut report.findings[0].number,
            |report| &mut report.findings[0].question,
            |report| &mut report.findings[0].notes[0],
            |report| &mut report.token[0].role,
            |report| &mut report.token[0].caller,
            |report| &mut report.token[0].fresh,
            |report| &mut report.token[0].result,
            |report| &mut report.removed[0],
            |report| &mut report.consequences[0],
            |report| {
                report.remaining.push(String::new());
                &mut report.remaining[0]
            },
            |report| {
                report.findings[0].notes.push(String::new());
                &mut report.findings[0].notes[1]
            },
        ];
        for sid in ["S-1-5-21-1-2-3-1001", "at s-1-9-7"] {
            for place in places {
                let mut report = report();
                sid.clone_into(place(&mut report));
                for refused in [render_markdown(&report), render_json(&report)] {
                    let refused = refused.expect_err("SID");
                    assert_eq!(refused.word, Word::ReportFailed);
                }
            }
        }
    }
}
