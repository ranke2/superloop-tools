//! Data-driven stand-in for an external program.
//!
//! A test describes the calls it expects as a [`StandIn`] and publishes a copy of the
//! `superloop-test-stand-in` program under the replaced program's name. The copy reads its
//! table from the file beside it, so it needs no environment and no script interpreter.

use std::env::consts::EXE_SUFFIX;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// The expected calls of one replaced program and the answers to them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StandIn {
    /// Absolute file that receives one line per observed event; see [`answer`].
    pub record: Option<PathBuf>,
    /// The first case that matches a call answers it.
    pub cases: Vec<Case>,
}

/// One expected argument list and its answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Case {
    /// Expected arguments after the program name, compared exactly.
    pub arguments: Vec<String>,
    /// Whether further arguments may follow the expected ones.
    pub more_arguments: bool,
    /// Whether to read standard input to its end, and record it, before answering.
    pub read_stdin: bool,
    /// Milliseconds to wait before answering.
    pub delay_ms: u64,
    /// Bytes for standard output.
    pub stdout: Vec<u8>,
    /// Bytes for standard error.
    pub stderr: Vec<u8>,
    /// Exit status.
    pub status: u8,
}

impl StandIn {
    /// Publish `program`, the built stand-in, as `name` in `directory` with this table.
    ///
    /// The host's executable suffix is appended to `name`. Returns the published path.
    ///
    /// # Errors
    /// Returns the failure to read `program`, to encode or write the table, or to publish.
    pub fn publish(&self, program: &Path, directory: &Path, name: &str) -> io::Result<PathBuf> {
        let published = directory.join(format!("{name}{EXE_SUFFIX}"));
        crate::publish_new(&published, &fs::read(program)?, 0o700)?;
        self.replace_table(&published)?;
        Ok(published)
    }

    /// Give an already published stand-in this table for its later calls.
    ///
    /// # Errors
    /// Returns an error for a record path that is relative or not Unicode, or a write failure.
    pub fn replace_table(&self, published: &Path) -> io::Result<()> {
        fs::write(table_path(published), self.encode()?)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let mut table = Vec::new();
        if let Some(record) = &self.record {
            let text = record
                .to_str()
                .filter(|_| record.is_absolute())
                .ok_or_else(|| invalid("stand-in record path must be absolute Unicode"))?;
            writeln!(table, "record\t{}", text.as_bytes().escape_ascii())?;
        }
        for case in &self.cases {
            writeln!(table, "case")?;
            for argument in &case.arguments {
                writeln!(table, "argument\t{}", argument.as_bytes().escape_ascii())?;
            }
            if case.more_arguments {
                writeln!(table, "more-arguments")?;
            }
            if case.read_stdin {
                writeln!(table, "read-stdin")?;
            }
            writeln!(table, "delay-ms\t{}", case.delay_ms)?;
            writeln!(table, "stdout\t{}", case.stdout.escape_ascii())?;
            writeln!(table, "stderr\t{}", case.stderr.escape_ascii())?;
            writeln!(table, "status\t{}", case.status)?;
        }
        Ok(table)
    }

    fn decode(text: &str) -> io::Result<Self> {
        let mut table = Self::default();
        for line in text.lines() {
            let (key, value) = line.split_once('\t').unwrap_or((line, ""));
            match (key, table.cases.last_mut()) {
                ("record", None) => table.record = Some(unescape_text(value)?.into()),
                ("case", _) => table.cases.push(Case::default()),
                ("argument", Some(case)) => case.arguments.push(unescape_text(value)?),
                ("more-arguments", Some(case)) => case.more_arguments = true,
                ("read-stdin", Some(case)) => case.read_stdin = true,
                ("delay-ms", Some(case)) => {
                    case.delay_ms = value.parse().map_err(io::Error::other)?;
                }
                ("stdout", Some(case)) => case.stdout = unescape(value)?,
                ("stderr", Some(case)) => case.stderr = unescape(value)?,
                ("status", Some(case)) => case.status = value.parse().map_err(io::Error::other)?,
                _ => return Err(invalid(&format!("unexpected stand-in table line: {line}"))),
            }
        }
        Ok(table)
    }

    /// Append one event in a single write, so concurrent calls do not mix within a line.
    fn note(&self, event: &str) -> io::Result<()> {
        let Some(record) = &self.record else {
            return Ok(());
        };
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(record)?
            .write_all(format!("{event}\n").as_bytes())
    }
}

impl Case {
    fn matches(&self, arguments: &[OsString]) -> bool {
        (arguments.len() == self.arguments.len()
            || self.more_arguments && arguments.len() > self.arguments.len())
            && self
                .arguments
                .iter()
                .zip(arguments)
                .all(|(expected, actual)| actual == expected.as_str())
    }
}

/// Answer one call to the stand-in published at `program` and return its exit status.
///
/// The record receives `CALL` followed by the arguments, `STDIN` followed by the bytes read,
/// and `EXIT` followed by the status once the answer is written. Fields are separated by
/// tabs and escaped as by `slice::escape_ascii`.
///
/// # Errors
/// Returns an error when no case matches, the table is missing or malformed, or a stream or
/// the record fails. No answer is written for a call that no case matches.
pub fn answer(
    program: &Path,
    arguments: &[OsString],
    mut stdin: impl Read,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> io::Result<u8> {
    let table = StandIn::decode(&fs::read_to_string(table_path(program))?)?;
    let mut call = String::from("CALL");
    for argument in arguments {
        call.push('\t');
        call.extend(argument.as_encoded_bytes().escape_ascii().map(char::from));
    }
    table.note(&call)?;
    let case = table
        .cases
        .iter()
        .find(|case| case.matches(arguments))
        .ok_or_else(|| invalid(&format!("no case matches: {call}")))?;
    if case.read_stdin {
        let mut input = Vec::new();
        stdin.read_to_end(&mut input)?;
        table.note(&format!("STDIN\t{}", input.escape_ascii()))?;
    }
    thread::sleep(Duration::from_millis(case.delay_ms));
    stdout.write_all(&case.stdout)?;
    stdout.flush()?;
    stderr.write_all(&case.stderr)?;
    stderr.flush()?;
    table.note(&format!("EXIT\t{}", case.status))?;
    Ok(case.status)
}

/// The table lies beside the program under its full name, suffix included.
fn table_path(program: &Path) -> PathBuf {
    let mut path = program.as_os_str().to_owned();
    path.push(".stand-in");
    path.into()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn unescape_text(text: &str) -> io::Result<String> {
    String::from_utf8(unescape(text)?).map_err(io::Error::other)
}

/// Reverse `slice::escape_ascii`.
fn unescape(text: &str) -> io::Result<Vec<u8>> {
    let malformed = || invalid(&format!("malformed escape in stand-in table: {text}"));
    let mut bytes = Vec::new();
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        if byte != b'\\' {
            bytes.push(byte);
            continue;
        }
        bytes.push(match rest.next().ok_or_else(malformed)? {
            b't' => b'\t',
            b'n' => b'\n',
            b'r' => b'\r',
            literal @ (b'\\' | b'\'' | b'"') => literal,
            b'x' => {
                let digits = [rest.next(), rest.next()].map(Option::unwrap_or_default);
                std::str::from_utf8(&digits)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .ok_or_else(malformed)?
            }
            _ => return Err(malformed()),
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ´test:unit:stand-in-table-round-trips-every-byte´
    #[test]
    fn stand_in_table_round_trips_every_byte() {
        let table = StandIn {
            record: Some(std::env::temp_dir().join("calls 'one'.log")),
            cases: vec![
                Case {
                    arguments: vec![String::new(), "tab\tline\r\n\\\"ä".to_owned()],
                    more_arguments: true,
                    read_stdin: true,
                    delay_ms: 7,
                    stdout: (0..=u8::MAX).collect(),
                    stderr: b"\n".to_vec(),
                    status: u8::MAX,
                },
                Case::default(),
            ],
        };
        let text = String::from_utf8(table.encode().expect("table")).expect("table text");
        assert_eq!(StandIn::decode(&text).expect("decoded table"), table);

        let relative = StandIn {
            record: Some("calls.log".into()),
            ..StandIn::default()
        };
        assert!(relative.encode().is_err());
    }

    /// ´test:unit:malformed-stand-in-table-is-refused´
    #[test]
    fn malformed_stand_in_table_is_refused() {
        for text in [
            "status\t0",
            "case\nunknown\t1",
            "case\nstatus\t256",
            "case\ndelay-ms\t-1",
            "case\nstdout\tend\\",
            "case\nstdout\t\\x4",
            "case\nstdout\t\\q",
            "case\nargument\t\\xff",
            "case\nrecord\tlate",
        ] {
            assert!(StandIn::decode(text).is_err(), "{text:?}");
        }
    }

    /// ´test:unit:stand-in-case-matches-exact-or-leading-arguments´
    #[test]
    fn stand_in_case_matches_exact_or_leading_arguments() {
        let exact = Case {
            arguments: vec!["-o".to_owned(), "alpha".to_owned()],
            ..Case::default()
        };
        let leading = Case {
            more_arguments: true,
            ..exact.clone()
        };
        let call = |words: &[&str]| -> Vec<OsString> { words.iter().map(Into::into).collect() };
        assert!(exact.matches(&call(&["-o", "alpha"])));
        assert!(!exact.matches(&call(&["-o", "alpha", "true"])));
        assert!(leading.matches(&call(&["-o", "alpha"])));
        assert!(leading.matches(&call(&["-o", "alpha", "true"])));
        for case in [exact, leading] {
            assert!(!case.matches(&call(&["-o"])));
            assert!(!case.matches(&call(&["-o", "beta"])));
        }
    }
}
