//! Command line and environment block in the form that process creation reads.

use crate::refusal::{Refusal, Word};
use std::collections::BTreeMap;

/// Longest command line in UTF-16 units, including the closing NUL.
pub const UNITS_MAX: usize = 32_767;

/// Quote `program` and `arguments` by the rules of the Microsoft C runtime and
/// return the units with their closing NUL.
///
/// # Errors
/// Returns `command-line` for a NUL, for a quote in the program and for a line
/// longer than [`UNITS_MAX`]. Nothing is shortened.
pub fn command_line(program: &str, arguments: &[String]) -> Result<Vec<u16>, Refusal> {
    if program.contains(['"', '\0']) || arguments.iter().any(|text| text.contains('\0')) {
        return Err(Word::CommandLine.into());
    }
    // The first element ends at the next quote; a backslash escapes nothing there.
    let mut line = format!("\"{program}\"");
    for argument in arguments {
        line.push(' ');
        push_quoted(&mut line, argument);
    }
    line.push('\0');
    let units: Vec<u16> = line.encode_utf16().collect();
    if units.len() > UNITS_MAX {
        return Err(Word::CommandLine.into());
    }
    Ok(units)
}

/// Quote `arguments` alone, for a start that names its program apart from them.
#[must_use]
pub fn parameters(arguments: &[String]) -> String {
    let mut line = String::new();
    for argument in arguments {
        if !line.is_empty() {
            line.push(' ');
        }
        push_quoted(&mut line, argument);
    }
    line
}

/// Append one argument. Backslashes count as escapes only before a quote, so
/// exactly those before an inner or the closing quote are doubled.
fn push_quoted(line: &mut String, argument: &str) {
    if !argument.is_empty() && !argument.contains([' ', '\t', '\n', '\u{b}', '"']) {
        line.push_str(argument);
        return;
    }
    line.push('"');
    let mut backslashes = 0;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                line.push_str(&"\\".repeat(backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        line.push(character);
    }
    line.push_str(&"\\".repeat(backslashes));
    line.push('"');
}

/// Build a Unicode environment block, sorted by name without regard to case,
/// with both closing NULs.
///
/// # Errors
/// Returns `environment-rejected` for an empty name, a NUL, a `=` in a name and
/// a repeated name.
pub fn environment_block(environment: &[(String, String)]) -> Result<Vec<u16>, Refusal> {
    let sorted = by_name(environment)?;
    let mut block = String::new();
    for (name, value) in sorted.into_values() {
        block.extend([name, "=", value, "\0"]);
    }
    if block.is_empty() {
        block.push('\0');
    }
    block.push('\0');
    Ok(block.encode_utf16().collect())
}

/// Check the rules of [`environment_block`] without building it.
pub(crate) fn check_environment(environment: &[(String, String)]) -> Result<(), Refusal> {
    by_name(environment).map(drop)
}

/// Pairs by the units of their name in upper case.
fn by_name(environment: &[(String, String)]) -> Result<BTreeMap<Vec<u16>, (&str, &str)>, Refusal> {
    let mut sorted = BTreeMap::new();
    for (name, value) in environment {
        let valid = !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0');
        let units = upper_case(name).encode_utf16().collect();
        if !valid || sorted.insert(units, (&**name, &**value)).is_some() {
            return Err(Word::EnvironmentRejected.into());
        }
    }
    Ok(sorted)
}

/// Upper case with one character for each, as Windows compares names. A letter
/// that only has a longer upper case stays as it is.
pub(crate) fn upper_case(text: &str) -> String {
    text.chars()
        .map(|character| {
            let mut upper = character.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(single), None) => single,
                _ => character,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{UNITS_MAX, command_line, environment_block, parameters};
    use crate::refusal::Word;

    fn line(arguments: &[&str]) -> String {
        let arguments: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
        let units = command_line(r"C:\a b\tool.exe", &arguments).expect("line");
        let (closing, text) = units.split_last().expect("closing NUL");
        assert_eq!(*closing, 0);
        String::from_utf16(text).expect("text")
    }

    fn pairs(environment: &[(&str, &str)]) -> Vec<(String, String)> {
        environment
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// ´test:unit:command-line-quotes-by-the-runtime-rules´
    #[test]
    fn command_line_quotes_by_the_runtime_rules() {
        assert_eq!(line(&[]), r#""C:\a b\tool.exe""#);
        for (argument, quoted) in [
            ("plain", "plain"),
            ("", r#""""#),
            ("a b", r#""a b""#),
            ("a\tb", "\"a\tb\""),
            ("a\nb", "\"a\nb\""),
            (r"C:\a\", r"C:\a\"),
            (r"C:\a b\", r#""C:\a b\\""#),
            (r"C:\a b\\", r#""C:\a b\\\\""#),
            (r"\\server\a b", r#""\\server\a b""#),
            (r#"a"b"#, r#""a\"b""#),
            (r#"a\"b"#, r#""a\\\"b""#),
            (r#"a\\"b"#, r#""a\\\\\"b""#),
            (r#"""#, r#""\"""#),
            ("\u{1f600}", "\u{1f600}"),
        ] {
            let expected = format!(r#""C:\a b\tool.exe" {quoted} end"#);
            assert_eq!(line(&[argument, "end"]), expected);
            let alone = parameters(&[argument.to_owned(), "end".to_owned()]);
            assert_eq!(alone, format!("{quoted} end"));
        }
    }

    /// ´test:unit:command-line-limit-at-its-edge´
    #[test]
    fn command_line_limit_at_its_edge() {
        // Two quotes, one space and the closing NUL surround both texts.
        let longest = "a".repeat(UNITS_MAX - 4 - 5);
        let units = command_line("a.exe", std::slice::from_ref(&longest)).expect("longest");
        assert_eq!(units.len(), UNITS_MAX);
        for (program, argument) in [
            ("a.exe", format!("{longest}a")),
            ("a.exe", "a\0".to_owned()),
            ("a\0.exe", String::new()),
            ("a\".exe", String::new()),
        ] {
            let refused = command_line(program, &[argument]).expect_err("refusal");
            assert_eq!(refused.word, Word::CommandLine);
        }
    }

    /// ´test:unit:environment-block-is-sorted-and-closed´
    #[test]
    fn environment_block_is_sorted_and_closed() {
        let block = environment_block(&pairs(&[("b", "2=x"), ("_", ""), ("C", "3"), ("A", "1")]));
        let expected: Vec<u16> = "A=1\0b=2=x\0C=3\0_=\0\0".encode_utf16().collect();
        assert_eq!(block, Ok(expected));
        assert_eq!(environment_block(&[]), Ok(vec![0, 0]));
    }

    /// ´test:unit:environment-block-refuses-ambiguous-names´
    #[test]
    fn environment_block_refuses_ambiguous_names() {
        for environment in [
            &[("", "x")][..],
            &[("=C:", "x")],
            &[("A=B", "x")],
            &[("A\0B", "x")],
            &[("A", "x\0B=y")],
            &[("Path", "x"), ("PATH", "x")],
            &[("\u{e4}", "x"), ("\u{c4}", "x")],
        ] {
            let refused = environment_block(&pairs(environment)).expect_err("refusal");
            assert_eq!(refused.word, Word::EnvironmentRejected);
        }
        assert!(environment_block(&pairs(&[("\u{df}", "x"), ("SS", "x")])).is_ok());
    }
}
