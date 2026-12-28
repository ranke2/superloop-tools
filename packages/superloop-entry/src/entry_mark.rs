//! Names of loops and helpers and the group marks derived from them.
//!
//! A mark is computed from the owner and the name whenever it is needed. No
//! part stores one, and no request carries one. The name rule, the derivation and
//! the issued form come from the platform layer, so the service and every reader
//! of a mark share one definition.

use sha2::{Digest, Sha256};
use std::fmt;
use superloop_cli_common::platform::entry_mark::{self, form_of, is_loop_name, mark};

pub use superloop_cli_common::platform::entry_mark::MarkForm;

/// Form that the installed service issues: the one that the platform layer registers
/// as measured. Without a registered form the build fails.
pub const ISSUED_FORM: MarkForm = match entry_mark::ISSUED_FORM {
    Some(form) => form,
    None => panic!("no form of the mark is measured"),
};

/// Largest number of sub-authorities in a SID.
const SUB_AUTHORITIES_MAX: usize = 15;

/// Which value broke its rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MarkError {
    /// The loop name is outside the name rule.
    #[error("the loop name is outside the name rule")]
    LoopName,
    /// The helper name is outside the name rule.
    #[error("the helper name is outside the name rule")]
    HelperName,
    /// The text is not the canonical form of a SID.
    #[error("the text is not a canonical SID")]
    Sid,
}

/// Loop name that satisfies the name rule.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LoopName(String);

impl LoopName {
    /// Accept lowercase ASCII letters, digits and hyphens, the first one no
    /// hyphen, at most 64 characters, and no Windows device name.
    ///
    /// # Errors
    /// Returns [`MarkError::LoopName`] for every other text.
    pub fn parse(text: &str) -> Result<Self, MarkError> {
        is_loop_name(text)
            .then(|| Self(text.to_owned()))
            .ok_or(MarkError::LoopName)
    }

    /// The accepted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Helper name that satisfies the same rule as a loop name.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HelperName(String);

impl HelperName {
    /// Accept a name by the rule of [`LoopName::parse`].
    ///
    /// # Errors
    /// Returns [`MarkError::HelperName`] for every other text.
    pub fn parse(text: &str) -> Result<Self, MarkError> {
        is_loop_name(text)
            .then(|| Self(text.to_owned()))
            .ok_or(MarkError::HelperName)
    }

    /// The accepted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// SID in its canonical text form, so equal SIDs are equal texts.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SidText(String);

impl SidText {
    /// Accept `S-1-` with a decimal authority and 1 to 15 sub-authorities, each
    /// a 32-bit value without leading zeros.
    ///
    /// # Errors
    /// Returns [`MarkError::Sid`] for every other text.
    pub fn parse(text: &str) -> Result<Self, MarkError> {
        let parts = text.strip_prefix("S-1-").ok_or(MarkError::Sid)?;
        let count = parts.split('-').count();
        let canonical = parts.split('-').all(|part| {
            part.parse::<u32>()
                .is_ok_and(|value| value.to_string() == part)
        });
        if canonical && (2..=SUB_AUTHORITIES_MAX + 1).contains(&count) {
            Ok(Self(text.to_owned()))
        } else {
            Err(MarkError::Sid)
        }
    }

    /// The canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SidText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Marks of one entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Marks {
    /// Mark that the private area admits.
    pub loop_mark: SidText,
    /// Mark that names the helper at a channel.
    pub helper_mark: Option<SidText>,
}

impl Marks {
    /// Every mark that the entered token carries.
    pub fn iter(&self) -> impl Iterator<Item = &SidText> {
        std::iter::once(&self.loop_mark).chain(self.helper_mark.as_ref())
    }

    /// Whether `sid` is one of the marks.
    #[must_use]
    pub fn contains(&self, sid: &SidText) -> bool {
        self.iter().any(|mark| mark == sid)
    }
}

/// Derive the marks of `name`, and of `helper` within it, for `owner`.
#[must_use]
pub fn marks(
    form: MarkForm,
    owner: &SidText,
    name: &LoopName,
    helper: Option<&HelperName>,
) -> Marks {
    Marks {
        loop_mark: SidText(mark(form, &["loop", owner.as_str(), name.as_str()])),
        helper_mark: helper.map(|helper| {
            SidText(mark(
                form,
                &["helper", owner.as_str(), name.as_str(), helper.as_str()],
            ))
        }),
    }
}

/// Whether `sid` has the shape of a mark in any form.
///
/// All forms are recognized, so no caller depends on naming the issued one.
#[must_use]
pub fn is_own_branch(sid: &SidText) -> bool {
    form_of(sid.as_str()).is_some()
}

/// Folder name of `owner` below the data root: 16 hexadecimal digits.
#[must_use]
pub fn owner_key(owner: &SidText) -> String {
    let mut sum = Sha256::new();
    sum.update(b"superloop-entry/owner/1\0");
    sum.update(owner.as_str().as_bytes());
    sum.finalize()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

#[cfg(test)]
mod tests {
    use super::{HelperName, LoopName, MarkForm, SidText, is_own_branch, marks, owner_key};

    const OWNER: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";

    fn sid(text: &str) -> SidText {
        SidText::parse(text).expect("SID")
    }

    /// ´test:unit:marks-have-fixed-values-in-every-form´
    #[test]
    fn marks_have_fixed_values_in_every_form() {
        let name = LoopName::parse("example-loop").expect("loop");
        let helper = HelperName::parse("example-helper").expect("helper");
        for (form, loop_mark, helper_mark) in [
            (
                MarkForm::K1,
                "S-1-5-21-1468162813-1803144781-1937722742-1517906693-1926159275-2750272521-742449260",
                "S-1-5-21-1468162813-1803144781-1937722742-1060723365-761140388-4244053825-1416606775",
            ),
            (
                MarkForm::K2,
                "S-1-5-21-1517906693-1926159275-2750272521-2918273645",
                "S-1-5-21-1060723365-761140388-4244053825-2918273645",
            ),
            (
                MarkForm::K3,
                "S-1-9-1468162813-1803144781-1937722742-1517906693-1926159275-2750272521-742449260",
                "S-1-9-1468162813-1803144781-1937722742-1060723365-761140388-4244053825-1416606775",
            ),
        ] {
            let derived = marks(form, &sid(OWNER), &name, Some(&helper));
            assert_eq!(derived.loop_mark.as_str(), loop_mark);
            assert_eq!(
                derived.helper_mark.as_ref().map(SidText::as_str),
                Some(helper_mark)
            );
            assert!(derived.iter().all(is_own_branch));
            assert!(
                derived
                    .iter()
                    .all(|mark| SidText::parse(mark.as_str()).is_ok())
            );
            assert_eq!(marks(form, &sid(OWNER), &name, None).helper_mark, None);
        }
        assert_eq!(owner_key(&sid(OWNER)), "9b725bb4e8f15651");
    }

    /// ´test:unit:foreign-sids-are-not-in-the-own-branch´
    #[test]
    fn foreign_sids_are_not_in_the_own_branch() {
        for text in [
            OWNER,
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-9-1468162813-1803144781",
        ] {
            assert!(!is_own_branch(&sid(text)), "{text}");
        }
        let unusual = "S-1-5-21-1468162813-1803144781-1937722742-7";
        assert!(is_own_branch(&sid(&format!("{unusual}-8"))));
    }

    /// A SID of the branch with the length of an account belongs to it too.
    /// ´claim:entry:the-whole-fixed-branch-counts-as-own´
    /// ´test:unit:own-branch-covers-every-length´
    #[test]
    fn own_branch_covers_every_length() {
        for tail in ["", "-7", "-7-8", "-7-8-9-10"] {
            let own = format!("S-1-5-21-1468162813-1803144781-1937722742{tail}");
            assert!(is_own_branch(&sid(&own)), "{own}");
        }
    }

    /// ´test:unit:entry-name-rule-at-its-edges´
    #[test]
    fn entry_name_rule_at_its_edges() {
        let longest = "a".repeat(64);
        for name in ["a", "7", "0-loop", "com0", "com10", "console", &longest] {
            assert!(LoopName::parse(name).is_ok(), "{name}");
            assert!(HelperName::parse(name).is_ok(), "{name}");
        }
        let too_long = "a".repeat(65);
        for name in [
            "", "-a", "A", "a_b", "a.b", "a b", "a/b", "ä", "con", "nul", "com1", "lpt9", &too_long,
        ] {
            assert!(LoopName::parse(name).is_err(), "{name}");
            assert!(HelperName::parse(name).is_err(), "{name}");
        }
    }

    /// ´test:unit:sid-text-is-canonical´
    #[test]
    fn sid_text_is_canonical() {
        let longest = format!("S-1-5{}", "-1".repeat(15));
        assert!(SidText::parse(&longest).is_ok());
        let too_long = format!("S-1-5{}", "-1".repeat(16));
        for text in [
            "",
            "S-1-5",
            "s-1-5-18",
            "S-1-5-018",
            "S-1-5-+18",
            "S-1-5-4294967296",
            "S-1-5-18-",
            "S-2-5-18",
            " S-1-5-18",
            &too_long,
        ] {
            assert!(SidText::parse(text).is_err(), "{text}");
        }
    }
}
