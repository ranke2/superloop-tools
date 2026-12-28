//! Enrolled owners and the released Windows version, as
//! `{"v":1,"owners":["account"],"windows":"10.0.12345.678"}` beside the program file.

use crate::area::OWNERS_MAX;
use crate::command_line::upper_case;
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use crate::wire::{Members, VERSION};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Largest configuration in bytes.
pub const CONFIGURATION_MAX: usize = 64 * 1024;
/// File name of the configuration in the program folder.
pub const FILE_NAME: &str = "entry.json";

/// Accounts whose programs may enter, and the Windows version that setup released.
/// Names are stored, never SIDs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Configuration {
    /// Names of local user accounts, at most [`crate::area::OWNERS_MAX`].
    pub owners: Vec<String>,
    /// Windows version on which setup ran, as major, minor, build and revision. A file
    /// without it names none, and no version counts as released then.
    pub windows: Option<String>,
}

impl Configuration {
    /// Whether setup released exactly the Windows version `version`.
    #[must_use]
    pub fn releases(&self, version: &str) -> bool {
        self.windows.as_deref() == Some(version)
    }
}

/// Read a configuration.
///
/// # Errors
/// Returns `configuration-failed` for unknown or repeated fields, another
/// version, an empty or repeated name, a name with a control character or a
/// backslash, a SID in place of a name, too many names, a Windows version that is not
/// four numbers, and too many bytes.
pub fn parse(bytes: &[u8]) -> Result<Configuration, Refusal> {
    let word = Word::ConfigurationFailed;
    let mut members = Members::parse(bytes, CONFIGURATION_MAX, word)?;
    members.version(word)?;
    let owners = members.texts("owners")?;
    // The one member that may be absent.
    let windows = match members.take("windows") {
        Ok(Value::String(version)) if is_version(&version) => Some(version),
        Ok(_) => return Err(word.into()),
        Err(_) => None,
    };
    members.finish()?;
    // Accounts are looked up without regard to case, so names repeat the same way.
    let distinct: BTreeSet<_> = owners.iter().map(|name| upper_case(name)).collect();
    if owners.len() > OWNERS_MAX
        || distinct.len() != owners.len()
        || !owners.iter().all(|name| is_local_name(name))
    {
        return Err(word.into());
    }
    Ok(Configuration { owners, windows })
}

/// Whether `text` is four decimal numbers with a dot between them.
fn is_version(text: &str) -> bool {
    text.split('.').count() == 4
        && text.split('.').all(|part| {
            part.bytes().all(|byte| byte.is_ascii_digit()) && part.parse::<u32>().is_ok()
        })
}

/// Whether `name` stays one account name behind the computer name: a NUL would
/// cut it and a backslash would name another authority.
fn is_local_name(name: &str) -> bool {
    !name.trim().is_empty()
        && !name.contains(|character: char| character.is_control() || character == '\\')
        && SidText::parse(name).is_err()
}

/// Write a configuration.
///
/// # Errors
/// Refuses a configuration that [`parse`] would refuse.
pub fn encode(configuration: &Configuration) -> Result<Vec<u8>, Refusal> {
    let mut record = json!({"v": VERSION, "owners": configuration.owners});
    if let Some(version) = &configuration.windows {
        record["windows"] = json!(version);
    }
    let bytes = record.to_string().into_bytes();
    parse(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{CONFIGURATION_MAX, Configuration, encode, parse};
    use crate::area::OWNERS_MAX;
    use crate::refusal::Word;

    fn numbered(count: usize) -> Configuration {
        Configuration {
            owners: (0..count).map(|index| format!("account {index}")).collect(),
            windows: Some("10.0.12345.678".to_owned()),
        }
    }

    /// ´test:unit:configuration-round-trips-up-to-the-owner-limit´
    #[test]
    fn configuration_round_trips_up_to_the_owner_limit() {
        for count in [0, 1, OWNERS_MAX] {
            let configuration = numbered(count);
            let bytes = encode(&configuration).expect("bytes");
            assert_eq!(parse(&bytes), Ok(configuration));
        }
        let refused = encode(&numbered(OWNERS_MAX + 1)).expect_err("too many");
        assert_eq!(refused.word, Word::ConfigurationFailed);
    }

    /// ´claim:entry:a-configuration-without-a-windows-version-releases-none´
    /// ´test:unit:configuration-releases-only-its-windows-version´
    #[test]
    fn configuration_releases_only_its_windows_version() {
        let old = br#"{"v":1,"owners":["account"]}"#;
        let earlier = parse(old).expect("earlier form");
        assert_eq!(earlier.windows, None);
        assert!(!earlier.releases("10.0.12345.678") && !earlier.releases(""));
        // An earlier program reads no member that it does not know.
        let written = encode(&earlier).expect("bytes");
        assert!(!written.windows(7).any(|part| part == b"windows"));

        let released = numbered(1);
        assert!(released.releases("10.0.12345.678"));
        for other in ["10.0.12345.679", "10.0.12346.678", "10.0.12345", ""] {
            assert!(!released.releases(other), "{other}");
        }
    }

    /// ´test:unit:configuration-size-limit-at-its-edge´
    #[test]
    fn configuration_size_limit_at_its_edge() {
        let mut bytes = encode(&numbered(1)).expect("bytes");
        bytes.resize(CONFIGURATION_MAX, b'\n');
        assert!(parse(&bytes).is_ok());
        bytes.push(b'\n');
        assert!(parse(&bytes).is_err());
    }

    /// ´test:unit:configuration-refuses-any-other-content´
    #[test]
    fn configuration_refuses_any_other_content() {
        for text in [
            "",
            r#"[1,["account"]]"#,
            r#"{"v":1}"#,
            r#"{"owners":["account"]}"#,
            r#"{"v":2,"owners":["account"]}"#,
            r#"{"v":1,"owners":"account"}"#,
            r#"{"v":1,"owners":[1]}"#,
            r#"{"v":1,"owners":["account"],"extra":1}"#,
            r#"{"v":1,"owners":["account"],"owners":["other"]}"#,
            r#"{"v":1,"owners":[""]}"#,
            r#"{"v":1,"owners":[" "]}"#,
            r#"{"v":1,"owners":["account","Account"]}"#,
            r#"{"v":1,"owners":["account\u0000x"]}"#,
            r#"{"v":1,"owners":["domain\\account"]}"#,
            r#"{"v":1,"owners":["S-1-5-21-1-2-3-1001"]}"#,
            r#"{"v":1,"owners":["account"],"windows":null}"#,
            r#"{"v":1,"owners":["account"],"windows":10}"#,
            r#"{"v":1,"owners":["account"],"windows":""}"#,
            r#"{"v":1,"owners":["account"],"windows":"10.0.12345"}"#,
            r#"{"v":1,"owners":["account"],"windows":"10.0.12345."}"#,
            r#"{"v":1,"owners":["account"],"windows":"10.0.12345.+1"}"#,
            r#"{"v":1,"owners":["account"],"windows":"10.0.12345.1","windows":"10.0.12345.1"}"#,
        ] {
            let refused = parse(text.as_bytes()).expect_err(text);
            assert_eq!(refused.word, Word::ConfigurationFailed, "{text}");
        }
    }
}
