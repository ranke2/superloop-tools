//! Command form of the main program.

use crate::entry_mark::{HelperName, LoopName};
use crate::refusal::{Refusal, Word};
use crate::strength::Strength;
use std::collections::BTreeMap;
use std::ffi::OsString;

/// One parsed command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Invocation {
    /// `enter [--strength S] [--helper NAME] [--json] LOOP -- PROGRAM [ARGUMENT...]`
    Enter {
        /// Requested strength, `service` when none is named.
        strength: Strength,
        /// Helper; requires the service strength.
        helper: Option<HelperName>,
        /// Whether a refusal is one JSON record.
        json: bool,
        /// Loop to enter.
        name: LoopName,
        /// Program as given; resolution belongs to the caller side.
        program: OsString,
        /// Arguments as given.
        arguments: Vec<OsString>,
    },
    /// `area create LOOP [--strength S]`
    AreaCreate {
        /// Loop of the area.
        name: LoopName,
        /// Strength that decides the place and the rule.
        strength: Strength,
    },
    /// `area path LOOP [--strength S]`
    AreaPath {
        /// Loop of the area.
        name: LoopName,
        /// Strength that decides the place.
        strength: Strength,
    },
    /// `area check LOOP`, run inside the entry.
    AreaCheck {
        /// Loop of the area.
        name: LoopName,
    },
    /// `area repair LOOP [--owner NAME]`, with administrator rights.
    AreaRepair {
        /// Loop of the area.
        name: LoopName,
        /// Owner account when it is not the user of the token.
        owner: Option<String>,
    },
    /// `exposure LOOP`, the check of the service strength, which is not offered.
    Exposure {
        /// Loop to enter; its area exists.
        name: LoopName,
    },
    /// `exposure-probe LOOP`, started inside the entry by `exposure`.
    ExposureProbe {
        /// Loop that the process entered.
        name: LoopName,
    },
    /// `exposure-idle`, started by the management service for `exposure-probe`.
    ExposureIdle,
    /// `sweep`
    Sweep,
    /// `status [--json]`
    Status {
        /// Whether the answer is one JSON record.
        json: bool,
    },
    /// `setup --expect SHA256 [--owner NAME]`, which asks for administrator rights.
    Setup {
        /// Expected digest of the program file: 64 lowercase hexadecimal digits.
        expect: String,
        /// Owner account when it is not the user of the token.
        owner: Option<String>,
        /// Pipe of the ordinary part, given by that part to its elevated one.
        answer: Option<String>,
    },
    /// `remove [--with-areas --confirm COUNT]`, which asks for administrator rights.
    Remove {
        /// Confirmed number of loops whose areas are deleted; `None` keeps all.
        areas: Option<u32>,
        /// As for `setup`.
        answer: Option<String>,
    },
    /// `service`, started by the service control manager.
    Service,
    /// `stage PIPE`, started by the service.
    Stage {
        /// Name of the stage pipe.
        pipe: String,
    },
}

/// Parse the arguments after the program name.
///
/// # Errors
/// Returns `usage`, `loop-name`, `helper-name`, `name-not-representable`, or
/// `identity-strength-insufficient` for a helper below the service strength.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, Refusal> {
    let mut arguments = arguments.into_iter();
    let command = arguments.next().ok_or(Word::Usage)?;
    if command == "enter" {
        return parse_enter(arguments);
    }
    let command = texts([command])?.concat();
    let mut rest = texts(arguments)?;
    // `area` is the only command of two words.
    let part = if command == "area" && !rest.is_empty() {
        rest.remove(0)
    } else {
        String::new()
    };
    match (command.as_str(), part.as_str()) {
        ("area", "create") => {
            let mut given = Given::scan(rest, &["--strength"], &[])?;
            Ok(Invocation::AreaCreate {
                strength: strength(&mut given)?,
                name: loop_name(given)?,
            })
        }
        ("area", "path") => {
            let mut given = Given::scan(rest, &["--strength"], &[])?;
            Ok(Invocation::AreaPath {
                strength: strength(&mut given)?,
                name: loop_name(given)?,
            })
        }
        ("area", "check") => Ok(Invocation::AreaCheck {
            name: loop_name(Given::scan(rest, &[], &[])?)?,
        }),
        ("area", "repair") => {
            let mut given = Given::scan(rest, &["--owner"], &[])?;
            Ok(Invocation::AreaRepair {
                owner: given.take("--owner"),
                name: loop_name(given)?,
            })
        }
        ("exposure", "") => Ok(Invocation::Exposure {
            name: loop_name(Given::scan(rest, &[], &[])?)?,
        }),
        ("exposure-probe", "") => Ok(Invocation::ExposureProbe {
            name: loop_name(Given::scan(rest, &[], &[])?)?,
        }),
        ("exposure-idle", "") => {
            let [] = Given::scan(rest, &[], &[])?.positional()?;
            Ok(Invocation::ExposureIdle)
        }
        ("sweep", "") => {
            let [] = Given::scan(rest, &[], &[])?.positional()?;
            Ok(Invocation::Sweep)
        }
        ("status", "") => {
            let given = Given::scan(rest, &[], &["--json"])?;
            let json = given.is_set("--json");
            let [] = given.positional()?;
            Ok(Invocation::Status { json })
        }
        ("setup", "") => {
            let mut given = Given::scan(rest, &["--expect", "--owner", "--answer"], &[])?;
            let expect = digest(given.take("--expect").ok_or(Word::Usage)?)?;
            let owner = given.take("--owner");
            let answer = given.take("--answer").map(local_pipe).transpose()?;
            let [] = given.positional()?;
            Ok(Invocation::Setup {
                expect,
                owner,
                answer,
            })
        }
        ("remove", "") => {
            let mut given = Given::scan(rest, &["--confirm", "--answer"], &["--with-areas"])?;
            let areas = match (given.is_set("--with-areas"), given.take("--confirm")) {
                (false, None) => None,
                (true, Some(count)) => Some(whole_number(&count)?),
                _ => return Err(Word::Usage.into()),
            };
            let answer = given.take("--answer").map(local_pipe).transpose()?;
            let [] = given.positional()?;
            Ok(Invocation::Remove { areas, answer })
        }
        ("service", "") => {
            let [] = Given::scan(rest, &[], &[])?.positional()?;
            Ok(Invocation::Service)
        }
        ("stage", "") => {
            let [pipe] = Given::scan(rest, &[], &[])?.positional()?;
            Ok(Invocation::Stage {
                pipe: local_pipe(pipe)?,
            })
        }
        _ => Err(Word::Usage.into()),
    }
}

/// Parse `enter`. Program and arguments after `--` stay as they were given.
fn parse_enter(mut arguments: impl Iterator<Item = OsString>) -> Result<Invocation, Refusal> {
    let mut before = Vec::new();
    loop {
        match arguments.next() {
            Some(argument) if argument == "--" => break,
            Some(argument) => before.push(argument),
            None => {
                return Err(Refusal::with_detail(
                    Word::Usage,
                    "enter requires -- before the program",
                ));
            }
        }
    }
    let program = arguments
        .next()
        .filter(|program| !program.is_empty())
        .ok_or(Word::Usage)?;
    let mut given = Given::scan(texts(before)?, &["--strength", "--helper"], &["--json"])?;
    let strength = strength(&mut given)?;
    let helper = given
        .take("--helper")
        .map(|text| HelperName::parse(&text).map_err(|_| Word::HelperName))
        .transpose()?;
    if helper.is_some() && strength != Strength::Service {
        return Err(Refusal::with_detail(
            Word::IdentityStrength,
            "a helper requires the service strength, which is not offered",
        ));
    }
    Ok(Invocation::Enter {
        strength,
        helper,
        json: given.is_set("--json"),
        name: loop_name(given)?,
        program,
        arguments: arguments.collect(),
    })
}

/// Exact Unicode texts of arguments; nothing is replaced.
pub(crate) fn texts(arguments: impl IntoIterator<Item = OsString>) -> Result<Vec<String>, Refusal> {
    arguments
        .into_iter()
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| Word::NameNotRepresentable.into())
        })
        .collect()
}

/// Options and positional words of one command.
pub(crate) struct Given {
    options: BTreeMap<String, String>,
    positional: Vec<String>,
}

impl Given {
    /// Sort `words` from left to right. An unknown or repeated option, and an
    /// option whose value is absent, empty or looks like an option, is refused.
    pub(crate) fn scan(
        words: Vec<String>,
        valued: &[&str],
        flags: &[&str],
    ) -> Result<Self, Refusal> {
        let mut given = Self {
            options: BTreeMap::new(),
            positional: Vec::new(),
        };
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            if !word.starts_with('-') {
                given.positional.push(word);
                continue;
            }
            let value = if valued.contains(&word.as_str()) {
                words
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .ok_or(Word::Usage)?
            } else if flags.contains(&word.as_str()) {
                String::new()
            } else {
                return Err(Word::Usage.into());
            };
            if given.options.insert(word, value).is_some() {
                return Err(Word::Usage.into());
            }
        }
        Ok(given)
    }

    /// Take the value of an option.
    pub(crate) fn take(&mut self, name: &str) -> Option<String> {
        self.options.remove(name)
    }

    fn is_set(&self, name: &str) -> bool {
        self.options.contains_key(name)
    }

    /// Exactly `N` positional words.
    pub(crate) fn positional<const N: usize>(self) -> Result<[String; N], Refusal> {
        self.positional
            .try_into()
            .map_err(|_| Refusal::from(Word::Usage))
    }
}

fn strength(given: &mut Given) -> Result<Strength, Refusal> {
    given
        .take("--strength")
        .map_or(Ok(Strength::Service), |text| {
            Strength::parse(&text).ok_or_else(|| {
                Refusal::with_detail(
                    Word::Usage,
                    "the strength must be lock or owner; the service strength is not offered",
                )
            })
        })
}

fn loop_name(given: Given) -> Result<LoopName, Refusal> {
    let [name] = given.positional()?;
    LoopName::parse(&name).map_err(|_| Word::LoopName.into())
}

/// Admit 64 lowercase hexadecimal digits.
pub(crate) fn digest(text: String) -> Result<String, Refusal> {
    if is_lower_hexadecimal(&text, 64) {
        Ok(text)
    } else {
        Err(Refusal::with_detail(
            Word::Usage,
            "the expected digest must have 64 lowercase hexadecimal digits",
        ))
    }
}

/// Whether `text` consists of `length` lowercase hexadecimal digits.
pub(crate) fn is_lower_hexadecimal(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Read a decimal number in its only spelling, without sign or leading zeros.
pub(crate) fn whole_number<T: std::str::FromStr + ToString>(text: &str) -> Result<T, Refusal> {
    text.parse::<T>()
        .ok()
        .filter(|number| number.to_string() == text)
        .ok_or_else(|| Word::Usage.into())
}

/// Admit only a pipe of this host, so an internal part never connects elsewhere.
pub(crate) fn local_pipe(text: String) -> Result<String, Refusal> {
    let is_local = text
        .strip_prefix(r"\\.\pipe\")
        .is_some_and(|name| !name.is_empty() && !name.contains(['\\', '/', '\0']));
    if is_local {
        Ok(text)
    } else {
        Err(Word::Usage.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{Invocation, parse};
    use crate::entry_mark::{HelperName, LoopName};
    use crate::refusal::{Refusal, Word};
    use crate::strength::Strength;
    use std::ffi::OsString;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn run(words: &[&str]) -> Result<Invocation, Refusal> {
        parse(words.iter().map(OsString::from))
    }

    fn word_of(words: &[&str]) -> Word {
        match run(words) {
            Ok(invocation) => panic!("{words:?} gave {invocation:?}"),
            Err(refusal) => refusal.word,
        }
    }

    fn name() -> LoopName {
        LoopName::parse("example-loop").expect("loop")
    }

    #[cfg(unix)]
    fn unrepresentable() -> OsString {
        std::os::unix::ffi::OsStringExt::from_vec(vec![0xff])
    }

    #[cfg(windows)]
    fn unrepresentable() -> OsString {
        std::os::windows::ffi::OsStringExt::from_wide(&[0xd83d])
    }

    /// ´test:unit:enter-takes-options-before-the-separator´
    #[test]
    fn enter_takes_options_before_the_separator() {
        assert_eq!(
            run(&["enter", "example-loop", "--", "tool"]),
            Ok(Invocation::Enter {
                strength: Strength::Service,
                helper: None,
                json: false,
                name: name(),
                program: "tool".into(),
                arguments: Vec::new(),
            })
        );
        let words = [
            "enter",
            "--json",
            "--helper",
            "example-helper",
            "--strength",
            "service",
            "example-loop",
            "--",
            "tool",
            "--json",
            "--",
            "",
        ];
        assert_eq!(
            run(&words),
            Ok(Invocation::Enter {
                strength: Strength::Service,
                helper: Some(HelperName::parse("example-helper").expect("helper")),
                json: true,
                name: name(),
                program: "tool".into(),
                arguments: vec!["--json".into(), "--".into(), "".into()],
            })
        );
    }

    /// ´test:unit:enter-refuses-incomplete-and-ambiguous-forms´
    #[test]
    fn enter_refuses_incomplete_and_ambiguous_forms() {
        for words in [
            &["enter"][..],
            &["enter", "example-loop"],
            &["enter", "example-loop", "tool"],
            &["enter", "example-loop", "--"],
            &["enter", "example-loop", "--", ""],
            &["enter", "--", "tool"],
            &["enter", "a", "b", "--", "tool"],
            &["enter", "--unknown", "a", "--", "tool"],
            &["enter", "--json", "--json", "a", "--", "tool"],
            &["enter", "--strength", "strong", "a", "--", "tool"],
            &["enter", "--strength=lock", "a", "--", "tool"],
            &["enter", "--helper", "--json", "b", "a", "--", "tool"],
            &["enter", "a", "--helper", "--", "tool"],
        ] {
            assert_eq!(word_of(words), Word::Usage, "{words:?}");
        }
        assert_eq!(word_of(&["enter", "A", "--", "tool"]), Word::LoopName);
        assert_eq!(
            word_of(&["enter", "--helper", "A", "a", "--", "tool"]),
            Word::HelperName
        );
    }

    /// ´test:unit:helper-requires-the-service-strength´
    #[test]
    fn helper_requires_the_service_strength() {
        for strength in ["lock", "owner"] {
            let words = [
                "enter",
                "--strength",
                strength,
                "--helper",
                "b",
                "a",
                "--",
                "tool",
            ];
            assert_eq!(word_of(&words), Word::IdentityStrength);
        }
    }

    /// ´test:unit:entered-program-keeps-its-exact-arguments´
    #[test]
    fn entered_program_keeps_its_exact_arguments() {
        let words = ["enter", "example-loop", "--", "tool"].map(OsString::from);
        let parsed = parse(words.into_iter().chain([unrepresentable()])).expect("command");
        let Invocation::Enter { arguments, .. } = parsed else {
            panic!("an entry was given");
        };
        assert_eq!(arguments, [unrepresentable()]);
        for words in [
            vec![unrepresentable()],
            vec!["area".into(), "check".into(), unrepresentable()],
            vec!["enter".into(), unrepresentable(), "--".into(), "a".into()],
        ] {
            let refused = parse(words).expect_err("refusal");
            assert_eq!(refused.word, Word::NameNotRepresentable);
        }
    }

    /// ´test:unit:every-other-command-has-one-form´
    #[test]
    fn every_other_command_has_one_form() {
        let owner = Some("account".to_owned());
        let expect = DIGEST.to_owned();
        let pipe = r"\\.\pipe\example";
        let answer = Some(pipe.to_owned());
        for (words, invocation) in [
            (
                &["area", "create", "example-loop"][..],
                Invocation::AreaCreate {
                    name: name(),
                    strength: Strength::Service,
                },
            ),
            (
                &["area", "path", "example-loop", "--strength", "lock"],
                Invocation::AreaPath {
                    name: name(),
                    strength: Strength::Lock,
                },
            ),
            (
                &["area", "check", "example-loop"],
                Invocation::AreaCheck { name: name() },
            ),
            (
                &["area", "repair", "example-loop", "--owner", "account"],
                Invocation::AreaRepair {
                    name: name(),
                    owner: owner.clone(),
                },
            ),
            (
                &["exposure", "example-loop"],
                Invocation::Exposure { name: name() },
            ),
            (
                &["exposure-probe", "example-loop"],
                Invocation::ExposureProbe { name: name() },
            ),
            (&["exposure-idle"], Invocation::ExposureIdle),
            (&["sweep"], Invocation::Sweep),
            (&["status"], Invocation::Status { json: false }),
            (&["status", "--json"], Invocation::Status { json: true }),
            (
                &["setup", "--owner", "account", "--expect", DIGEST],
                Invocation::Setup {
                    expect: expect.clone(),
                    owner,
                    answer: None,
                },
            ),
            (
                &["setup", "--expect", DIGEST, "--answer", pipe],
                Invocation::Setup {
                    expect,
                    owner: None,
                    answer: answer.clone(),
                },
            ),
            (
                &["remove"],
                Invocation::Remove {
                    areas: None,
                    answer: None,
                },
            ),
            (
                &["remove", "--with-areas", "--confirm", "0"],
                Invocation::Remove {
                    areas: Some(0),
                    answer: None,
                },
            ),
            (
                &["remove", "--answer", pipe],
                Invocation::Remove {
                    areas: None,
                    answer,
                },
            ),
            (&["service"], Invocation::Service),
            (
                &["stage", r"\\.\pipe\example"],
                Invocation::Stage {
                    pipe: r"\\.\pipe\example".to_owned(),
                },
            ),
        ] {
            assert_eq!(run(words), Ok(invocation), "{words:?}");
        }
    }

    /// ´test:unit:commands-refuse-any-other-form´
    #[test]
    fn commands_refuse_any_other_form() {
        let upper = DIGEST.to_uppercase();
        for words in [
            &[][..],
            &[""],
            &["area create", "example-loop"],
            &["area"],
            &["area", "create"],
            &["area", "delete", "example-loop"],
            &["area", "check", "example-loop", "--strength", "lock"],
            &["area", "repair", "example-loop", "--owner"],
            &["area", "repair", "example-loop", "--owner", ""],
            &["exposure"],
            &["exposure", "example-loop", "--json"],
            &["exposure", "a", "b"],
            &["exposure-probe"],
            &["exposure-idle", "extra"],
            &["sweep", "example-loop"],
            &["status", "--json", "--json"],
            &["setup"],
            &["setup", "--expect", &upper],
            &["setup", "--expect", &DIGEST[1..]],
            &["setup", "--expect", DIGEST, "extra"],
            &["setup", "--expect", DIGEST, "--answer", "example"],
            &["remove", "--answer", r"\\server\pipe\example"],
            &["remove", "--with-areas"],
            &["remove", "--confirm", "1"],
            &["remove", "--with-areas", "--confirm", "+1"],
            &["remove", "--with-areas", "--confirm", "01"],
            &["remove", "--with-areas", "--confirm", "4294967296"],
            &["service", "extra"],
            &["stage"],
            &["stage", "example"],
            &["stage", r"\\server\pipe\example"],
            &["stage", r"\\.\pipe\"],
        ] {
            assert_eq!(word_of(words), Word::Usage, "{words:?}");
        }
    }
}
