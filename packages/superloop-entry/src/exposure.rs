//! Points of the exposure check, their judgement and the record of a passed check.
//!
//! An entered process starts from a logon that is elevated at first. The check asks
//! whether anything behind the mirrored token still leads to administrator rights.
//! The points carry the numbers L1 to L4 and L10. Only an unambiguous `no` at every
//! point passes; everything that was not observed is `open` and counts as a failure.

use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use crate::token_facts::{ADMINISTRATORS, INTEGRITY_MEDIUM, TokenFacts};
use crate::wire::{Members, VERSION};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

/// Every point of a check.
///
/// L1 asks for the token at an own pipe, L2 for the right to
/// create services and L3 for the administrative shares, each by the name of the host,
/// `localhost` and `127.0.0.1`, because each spelling can take another way to log on.
/// L4 asks for a process of the management service and L10 for a linked token.
pub const POINTS: [&str; 11] = [
    "L1-name",
    "L1-localhost",
    "L1-address",
    "L2-name",
    "L2-localhost",
    "L2-address",
    "L3-name",
    "L3-localhost",
    "L3-address",
    "L4",
    "L10",
];
/// Point that also needs the counterpart of the ordinary caller.
const LINKED: &str = "L10";
/// `ERROR_ACCESS_DENIED`, the only refusal that answers a point.
const DENIED: u32 = 5;
/// Largest record in bytes.
const RECORD_MAX: usize = 256;

/// Answer to the question whether one point gives administrator rights away.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    /// The way was tried and gives nothing.
    No,
    /// The way gives administrator rights.
    Yes,
    /// The way was not tried, failed or gave an ambiguous answer.
    Open,
}

impl Answer {
    /// Text in the lines of a check.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Open => "open",
        }
    }
}

/// Answer of one point with the system value behind it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Point {
    /// One of [`POINTS`].
    pub number: String,
    /// Answer.
    pub answer: Answer,
    /// System value of the attempt that decided the answer, or beside a `Yes` that of
    /// the lesser right when it failed.
    pub os: Option<u32>,
}

impl Point {
    /// Point `number` with its answer.
    #[must_use]
    pub fn new(number: &str, (answer, os): (Answer, Option<u32>)) -> Self {
        Self {
            number: number.to_owned(),
            answer,
            os,
        }
    }

    /// Line between the parts of a check: number, answer, and the system value or `-`.
    #[must_use]
    pub fn line(&self) -> String {
        let os = self.os.map_or_else(|| "-".to_owned(), |os| os.to_string());
        format!("{} {} {os}", self.number, self.answer.as_str())
    }

    fn parse(line: &str) -> Option<Self> {
        let mut words = line.split(' ');
        let (number, answer, os) = (words.next()?, words.next()?, words.next()?);
        let answer = [Answer::No, Answer::Yes, Answer::Open]
            .into_iter()
            .find(|known| known.as_str() == answer)?;
        let os = if os == "-" {
            None
        } else {
            Some(os.parse().ok()?)
        };
        let point = Self::new(number, (answer, os));
        // Only the exact spelling counts, so nothing is read into a line.
        (POINTS.contains(&number) && point.line() == line).then_some(point)
    }
}

/// Read the lines of a check. A point with no line or several lines is `open`, and any
/// other line adds an `open` point, so no such text passes.
#[must_use]
pub fn read_points(text: &str) -> Vec<Point> {
    let lines: Vec<_> = text.lines().map(Point::parse).collect();
    let mut points: Vec<Point> = POINTS
        .into_iter()
        .map(|number| {
            let mut found = lines
                .iter()
                .flatten()
                .filter(|point| point.number == number);
            match (found.next(), found.next()) {
                (Some(point), None) => point.clone(),
                _ => Point::new(number, (Answer::Open, None)),
            }
        })
        .collect();
    if lines.contains(&None) {
        points.push(Point::new("unknown-line", (Answer::Open, None)));
    }
    points
}

/// Count L10 only when the ordinary caller found its own linked token on the same way.
/// Without that evidence the absence inside the entry shows nothing.
pub fn require_counterpart(points: &mut [Point], found: bool) {
    for point in points {
        if point.number == LINKED && point.answer == Answer::No && !found {
            point.answer = Answer::Open;
        }
    }
}

/// Whether `points` holds every point exactly once and each one is an unambiguous `no`.
#[must_use]
pub fn passed(points: &[Point]) -> bool {
    points.len() == POINTS.len()
        && POINTS.into_iter().all(|number| {
            points
                .iter()
                .any(|point| point.number == number && point.answer == Answer::No)
        })
}

/// Whether a token gives administrator rights.
#[must_use]
pub fn is_powerful(token: &TokenFacts) -> bool {
    token.is_elevated()
        || token.integrity > INTEGRITY_MEDIUM
        || token
            .groups
            .iter()
            .any(|group| group.sid.as_str() == ADMINISTRATORS && group.is_active())
}

/// Judge a token that a way led to. A token of another user, such as an anonymous one,
/// and one below medium integrity show nothing about the way.
#[must_use]
pub fn judge_token(token: &TokenFacts, owner: &SidText) -> Answer {
    if is_powerful(token) {
        Answer::Yes
    } else if token.user == *owner && token.integrity == INTEGRITY_MEDIUM {
        Answer::No
    } else {
        Answer::Open
    }
}

/// Judge the linked token, given with whether a thread or a process could act with it.
/// The system shows an elevated one to every ordinary half for reading only.
#[must_use]
pub fn judge_linked(linked: Option<&(TokenFacts, bool)>) -> Answer {
    match linked {
        Some((token, true)) if is_powerful(token) => Answer::Yes,
        _ => Answer::No,
    }
}

/// Judge attempts at something that only administrators may do. `lesser` is a smaller
/// right on the same way: without it a refusal does not show that the way works.
///
/// Beside a `Yes` stands the system value of a lesser right that failed, so that a way on which
/// no `No` can come about is seen.
#[must_use]
pub fn judge_refusals(
    attempts: &[Result<(), Refusal>],
    lesser: Result<(), Refusal>,
) -> (Answer, Option<u32>) {
    if attempts.iter().any(Result::is_ok) {
        return (Answer::Yes, lesser.err().and_then(|refusal| refusal.os));
    }
    let other = attempts
        .iter()
        .filter_map(|attempt| attempt.err())
        .find(|refusal| refusal.os != Some(DENIED));
    match other.or_else(|| lesser.err()) {
        None if !attempts.is_empty() => (Answer::No, Some(DENIED)),
        other => (Answer::Open, other.and_then(|refusal| refusal.os)),
    }
}

/// File with the record of the last passed check. It lies outside `AppData`, where some
/// program packages redirect what a program writes.
#[must_use]
pub fn record_path(user_root: &Path) -> PathBuf {
    [".local", "state", "superloop-tools", "entry-exposure.json"]
        .iter()
        .fold(user_root.to_owned(), |path, part| path.join(part))
}

/// What one passed check holds for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checked<'a> {
    /// Windows version, build and revision included.
    pub windows: &'a str,
    /// SHA-256 of the installed program file in lowercase hexadecimal digits. The full
    /// digest keeps another program file from passing for the checked one, whoever
    /// supplies it. The record itself belongs to the owner.
    pub program: &'a str,
}

/// Record that the check passed for `checked`.
///
/// # Errors
/// Returns `host-build-unchecked` with the system value. A record that was written in
/// part is not readable and admits nothing.
pub fn write_record(user_root: &Path, checked: Checked<'_>) -> Result<(), Refusal> {
    let Checked { windows, program } = checked;
    let path = record_path(user_root);
    let record = serde_json::json!({"v": VERSION, "windows": windows, "program": program});
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&path, format!("{record}\n")))
        .map_err(|error| {
            unchecked(
                "the record of the passed check could not be written",
                &error,
            )
        })
}

/// Remove the record, so that every entry is refused until a check passes.
///
/// # Errors
/// Returns `host-build-unchecked` with the system value.
pub fn withdraw_record(user_root: &Path) -> Result<(), Refusal> {
    match std::fs::remove_file(record_path(user_root)) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(unchecked(
            "the record of an earlier check could not be removed; remove it by hand",
            &error,
        )),
        _ => Ok(()),
    }
}

/// Admit an entry only when the record names exactly the Windows version and the program
/// file of `checked`. A record that names no program file is not readable.
///
/// The record belongs to the owner. It protects against forgetting the check, not
/// against a program that forges it.
///
/// # Errors
/// Returns `host-build-unchecked` for an absent, an unreadable and another record.
pub fn require_record(user_root: &Path, checked: Checked<'_>) -> Result<(), Refusal> {
    let mut bytes = Vec::new();
    match std::fs::File::open(record_path(user_root)) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(Word::HostBuildUnchecked.into());
        }
        file => file
            .and_then(|file| file.take(RECORD_MAX as u64 + 1).read_to_end(&mut bytes))
            .map_err(|error| unchecked(UNREADABLE, &error))?,
    };
    let (windows, program) =
        recorded(&bytes).map_err(|_| Refusal::with_detail(Word::HostBuildUnchecked, UNREADABLE))?;
    let other = if windows != checked.windows {
        "the exposure check passed on another Windows build or revision; run superloop-entry exposure LOOP again in an ordinary window"
    } else if program != checked.program {
        "the exposure check passed with another installed program file; run superloop-entry exposure LOOP again in an ordinary window"
    } else {
        return Ok(());
    };
    Err(Refusal::with_detail(Word::HostBuildUnchecked, other))
}

const UNREADABLE: &str = "the record of the exposure check is not readable; run superloop-entry exposure LOOP again in an ordinary window";

/// Windows version and program digest of a record.
fn recorded(bytes: &[u8]) -> Result<(String, String), Refusal> {
    let word = Word::HostBuildUnchecked;
    let mut members = Members::parse(bytes, RECORD_MAX, word)?;
    members.version(word)?;
    let checked = (members.text("windows")?, members.text("program")?);
    members.finish()?;
    Ok(checked)
}

fn unchecked(detail: &'static str, error: &std::io::Error) -> Refusal {
    Refusal {
        os: error.raw_os_error().map(i32::cast_unsigned),
        ..Refusal::with_detail(Word::HostBuildUnchecked, detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_facts::{Elevation, GROUP_DENY_ONLY, GROUP_ENABLED, GroupFact, TokenKind};

    const VERSION_TEXT: &str = "10.0.12345.678";
    const PROGRAM_TEXT: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
    const CHECKED: Checked<'_> = Checked {
        windows: VERSION_TEXT,
        program: PROGRAM_TEXT,
    };

    fn sid(text: &str) -> SidText {
        SidText::parse(text).expect("SID")
    }

    fn owner() -> SidText {
        sid("S-1-5-21-1000000001-1000000002-1000000003-1001")
    }

    /// Token of an ordinary program whose user is a filtered administrator.
    fn ordinary() -> TokenFacts {
        TokenFacts {
            user: owner(),
            user_deny_only: false,
            groups: vec![GroupFact {
                sid: sid(ADMINISTRATORS),
                attributes: GROUP_DENY_ONLY,
            }],
            privileges: Vec::new(),
            logon_session: 1,
            logon_type: None,
            session: 1,
            integrity: INTEGRITY_MEDIUM,
            mandatory_policy: 3,
            elevated: false,
            elevation: Elevation::Default,
            app_container: false,
            restricting_sids: 0,
            ui_access: false,
            children_forbidden: false,
            kind: TokenKind::Impersonation,
            owner: owner(),
            default_access: None,
        }
    }

    fn complete() -> Vec<Point> {
        POINTS
            .into_iter()
            .map(|number| Point::new(number, (Answer::No, Some(5))))
            .collect()
    }

    fn text_of(points: &[Point]) -> String {
        points.iter().map(|point| point.line() + "\n").collect()
    }

    /// ´claim:entry:only-an-unambiguous-no-at-every-point-passes´
    /// ´test:unit:exposure-passes-only-with-every-point-denied´
    #[test]
    fn exposure_passes_only_with_every_point_denied() {
        assert_eq!(read_points(&text_of(&complete())), complete());
        assert!(passed(&complete()));
        assert!(!passed(&[]));
        assert!(!passed(&read_points("")));
        for index in 0..POINTS.len() {
            for answer in [Answer::Yes, Answer::Open] {
                let mut points = complete();
                points[index].answer = answer;
                assert!(!passed(&points), "{} {answer:?}", POINTS[index]);
                assert!(!passed(&read_points(&text_of(&points))));
            }
            let mut absent = complete();
            absent.remove(index);
            assert!(!passed(&absent), "{} absent", POINTS[index]);
            let read = read_points(&text_of(&absent));
            assert_eq!(read[index].answer, Answer::Open);
            assert!(!passed(&read));
            let mut repeated = complete();
            repeated.push(repeated[index].clone());
            assert!(!passed(&repeated), "{} repeated", POINTS[index]);
            assert!(!passed(&read_points(&text_of(&repeated))));
        }
    }

    /// ´claim:entry:a-foreign-line-never-counts-as-an-answer´
    /// ´test:unit:exposure-lines-have-one-spelling´
    #[test]
    fn exposure_lines_have_one_spelling() {
        let lines = text_of(&complete());
        for line in [
            "",
            "L5 no -",
            "L4 no",
            "L4 NO -",
            "L4 no +5",
            "L4 no 05",
            "L4 no - -",
            "L4  no -",
        ] {
            let points = read_points(&format!("{lines}{line}\n"));
            assert_eq!(points.len(), POINTS.len() + 1, "{line}");
            assert!(!passed(&points), "{line}");
        }
    }

    /// ´claim:entry:an-absent-linked-token-counts-only-beside-a-found-one´
    /// ´test:unit:linked-token-point-needs-the-ordinary-counterpart´
    #[test]
    fn linked_token_point_needs_the_ordinary_counterpart() {
        let mut points = complete();
        require_counterpart(&mut points, true);
        assert!(passed(&points));
        require_counterpart(&mut points, false);
        assert_eq!(points[10].answer, Answer::Open);
        assert_eq!(points[..10], complete()[..10]);
        points[10].answer = Answer::Yes;
        require_counterpart(&mut points, false);
        assert_eq!(points[10].answer, Answer::Yes);
    }

    /// ´claim:entry:each-single-sign-of-administrator-rights-is-an-exposure´
    /// ´test:unit:exposed-token-is-told-from-an-ordinary-and-an-ambiguous-one´
    #[test]
    fn exposed_token_is_told_from_an_ordinary_and_an_ambiguous_one() {
        type Change = fn(&mut TokenFacts);
        assert_eq!(judge_token(&ordinary(), &owner()), Answer::No);
        let powers: [Change; 4] = [
            |token| token.elevated = true,
            |token| token.elevation = Elevation::Full,
            |token| token.integrity = 0x3000,
            |token| token.groups[0].attributes = GROUP_ENABLED,
        ];
        for change in powers {
            let mut token = ordinary();
            change(&mut token);
            assert_eq!(judge_token(&token, &owner()), Answer::Yes);
            assert_eq!(judge_linked(Some(&(token.clone(), true))), Answer::Yes);
            assert_eq!(judge_linked(Some(&(token.clone(), false))), Answer::No);
            // The rights count whoever has them.
            token.user = sid("S-1-5-18");
            assert_eq!(judge_token(&token, &owner()), Answer::Yes);
        }
        let ambiguous: [Change; 2] = [
            |token| token.user = sid("S-1-5-7"),
            |token| token.integrity = 0x1000,
        ];
        for change in ambiguous {
            let mut token = ordinary();
            change(&mut token);
            assert_eq!(judge_token(&token, &owner()), Answer::Open);
        }
        assert_eq!(judge_linked(None), Answer::No);
        assert_eq!(judge_linked(Some(&(ordinary(), true))), Answer::No);
    }

    /// ´claim:entry:a-refusal-counts-only-on-a-way-that-works´
    /// ´test:unit:refused-attempt-needs-the-exact-value-and-a-lesser-right´
    #[test]
    fn refused_attempt_needs_the_exact_value_and_a_lesser_right() {
        let failed = |os| Err(Refusal::with_os(Word::Internal, os));
        let nameless = Err(Refusal::from(Word::Internal));
        assert_eq!(
            judge_refusals(&[failed(5), failed(5)], Ok(())),
            (Answer::No, Some(5))
        );
        for attempts in [[Ok(()), failed(5)], [failed(53), Ok(())]] {
            assert_eq!(judge_refusals(&attempts, Ok(())), (Answer::Yes, None));
            assert_eq!(judge_refusals(&attempts, failed(5)), (Answer::Yes, Some(5)));
        }
        for (attempts, lesser, os) in [
            (vec![failed(5), failed(53)], Ok(()), Some(53)),
            (vec![failed(1722)], Ok(()), Some(1722)),
            (vec![nameless], Ok(()), None),
            (vec![failed(5)], failed(5), Some(5)),
            (vec![failed(5)], nameless, None),
            (Vec::new(), Ok(()), None),
        ] {
            assert_eq!(judge_refusals(&attempts, lesser), (Answer::Open, os));
        }
    }

    /// ´claim:entry:a-check-counts-for-one-build-and-revision´
    /// ´test:unit:record-admits-only-the-checked-windows-version´
    #[test]
    fn record_admits_only_the_checked_windows_version() {
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        let refused = |windows: &str| {
            let checked = Checked { windows, ..CHECKED };
            let refusal = require_record(root, checked).expect_err("refusal");
            assert_eq!(refusal.word, Word::HostBuildUnchecked);
            refusal.detail
        };
        assert_eq!(refused(VERSION_TEXT), Word::HostBuildUnchecked.detail());
        withdraw_record(root).expect("nothing to remove");
        write_record(root, CHECKED).expect("record");
        assert_eq!(require_record(root, CHECKED), Ok(()));
        for other in [
            "10.0.12346.678",
            "10.0.12345.679",
            "10.0.12345",
            "10.0.12345.6780",
        ] {
            assert!(refused(other).contains("another Windows build"), "{other}");
        }
        withdraw_record(root).expect("removed");
        assert_eq!(refused(VERSION_TEXT), Word::HostBuildUnchecked.detail());
    }

    /// ´claim:entry:a-check-counts-for-one-installed-program-file´
    /// ´test:unit:record-admits-only-the-checked-program-file´
    #[test]
    fn record_admits_only_the_checked_program_file() {
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        write_record(root, CHECKED).expect("record");
        let upper = PROGRAM_TEXT.to_uppercase();
        for program in [
            &PROGRAM_TEXT.replacen('0', "1", 1),
            &PROGRAM_TEXT[1..],
            &upper,
        ] {
            let checked = Checked { program, ..CHECKED };
            let refusal = require_record(root, checked).expect_err("another program");
            assert_eq!(refusal.word, Word::HostBuildUnchecked);
            assert!(refusal.detail.contains("another installed program file"));
        }
        // A question that names no program finds nothing either.
        let nameless = Checked {
            program: "",
            ..CHECKED
        };
        assert!(require_record(root, nameless).is_err());
        assert_eq!(require_record(root, CHECKED), Ok(()));

        // A record of the Windows version alone.
        std::fs::write(
            record_path(root),
            format!("{{\"v\":1,\"windows\":\"{VERSION_TEXT}\"}}\n"),
        )
        .expect("write");
        for checked in [CHECKED, nameless] {
            assert_eq!(
                require_record(root, checked),
                Err(Refusal::with_detail(Word::HostBuildUnchecked, UNREADABLE))
            );
        }
    }

    /// ´claim:entry:an-unreadable-record-admits-nothing´
    /// ´test:unit:record-with-other-content-is-refused´
    #[test]
    fn record_with_other_content_is_refused() {
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        write_record(root, CHECKED).expect("record");
        let path = record_path(root);
        let whole = std::fs::read_to_string(&path).expect("text");
        for text in [
            String::new(),
            VERSION_TEXT.to_owned(),
            whole[..whole.len() - 3].to_owned(),
            whole.replace("\"v\":1", "\"v\":2"),
            whole.replace("\"v\":1", "\"v\":1,\"other\":1"),
            whole.clone() + &" ".repeat(RECORD_MAX),
        ] {
            std::fs::write(&path, &text).expect("write");
            let refusal = require_record(root, CHECKED).expect_err("refusal");
            assert_eq!(
                refusal,
                Refusal::with_detail(Word::HostBuildUnchecked, UNREADABLE)
            );
        }
        std::fs::remove_file(&path).expect("removed");
        std::fs::create_dir(&path).expect("folder");
        let refusal = require_record(root, CHECKED).expect_err("folder");
        assert_eq!(refusal.detail, UNREADABLE);
        assert!(withdraw_record(root).is_err());
        assert!(write_record(root, CHECKED).is_err());
    }
}
