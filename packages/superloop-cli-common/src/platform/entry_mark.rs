//! The group mark of an entered loop: name rule, derivation and recognition.
//!
//! The mark is computed from the owner's account and the loop's name whenever it
//! is needed. Nothing stores one, and no register or report carries the text of one.
//! The rules are pure and exist on every host. The tests of this layer and those of the
//! entry service hold the derivation to the same fixed values.

use sha2::{Digest, Sha256};

/// Fixed branch of the marks, drawn at random once; it names no machine.
const BRANCH: &str = "1468162813-1803144781-1937722742";
/// Fixed last part of the form `K2`.
const K2_TAIL: &str = "2918273645";
/// Longest accepted loop or helper name; the name becomes one folder.
const NAME_MAX: usize = 64;

/// Shape of a mark. The host decides at logon which shapes it accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarkForm {
    /// Account authority, fixed branch, 128 derived bits.
    K1,
    /// Length of an account SID, 96 derived bits, fixed tail.
    K2,
    /// Resource manager authority, fixed branch, 128 derived bits.
    K3,
}

/// The form that a measured host accepted, or none.
///
/// The layer selects a form here alone. With `None`, every operation that would name or
/// confirm an entry refuses. A form says how a mark is written, not that a service exists.
///
/// Measured on Windows 11 build 26300, for an account with an elevated half: the logon
/// takes a mark of the form `K1`, which the entered token carries as an active group.
/// Whether a logon takes `K2` or `K3` is unmeasured. The logon that took `K1` is not
/// offered: a measurement found administrator rights behind it.
pub const ISSUED_FORM: Option<MarkForm> = Some(MarkForm::K1);

/// Whether the entry service accepts the name of a loop or a helper: lower-case ASCII
/// letters, digits and hyphens, the first one no hyphen, at most 64 characters, and no
/// Windows device name.
#[must_use]
pub fn is_loop_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !super::is_device(name)
}

/// The mark of a loop for one owner in the text form of a SID, or none for a name
/// outside the rule of [`is_loop_name`].
///
/// `owner_sid` is the text that the host writes for the owner's account. Another
/// spelling of the same identity would give another mark.
#[cfg(any(windows, test))]
pub(super) fn loop_mark(form: MarkForm, owner_sid: &str, loop_name: &str) -> Option<String> {
    is_loop_name(loop_name).then(|| mark(form, &["loop", owner_sid, loop_name]))
}

/// Derive a mark from its parts, in the text form of a SID.
///
/// The parts of a loop's mark are `loop`, the owner's SID and the loop's name; those of a
/// helper's mark are `helper`, the owner's SID, the loop's name and the helper's name. The
/// function checks none of them: the caller has accepted the names with [`is_loop_name`]
/// and holds the SID in the host's spelling.
#[must_use]
pub fn mark(form: MarkForm, parts: &[&str]) -> String {
    let mut sum = Sha256::new();
    for part in std::iter::once(&"superloop-entry/mark/1").chain(parts) {
        sum.update(part.as_bytes());
        sum.update([0]);
    }
    let sum = sum.finalize();
    let word = |index: usize| {
        u32::from_le_bytes([
            sum[index * 4],
            sum[index * 4 + 1],
            sum[index * 4 + 2],
            sum[index * 4 + 3],
        ])
    };
    let [h1, h2, h3, h4] = [word(0), word(1), word(2), word(3)];
    match form {
        MarkForm::K1 => format!("S-1-5-21-{BRANCH}-{h1}-{h2}-{h3}-{h4}"),
        MarkForm::K2 => format!("S-1-5-21-{h1}-{h2}-{h3}-{K2_TAIL}"),
        MarkForm::K3 => format!("S-1-9-{BRANCH}-{h1}-{h2}-{h3}-{h4}"),
    }
}

/// The form of a SID in the own branch, or none for a foreign SID.
///
/// All forms are recognized, whichever one is issued, and so is a SID of the
/// branch with an unusual length: a token that carries any of them is not an
/// ordinary token of the owner. A mark that names a helper is recognized too.
#[must_use]
pub fn form_of(sid: &str) -> Option<MarkForm> {
    let in_branch = |rest: &str| {
        rest.strip_prefix(BRANCH)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('-'))
    };
    if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
        let mut parts = rest.split('-').skip(3);
        if parts.next() == Some(K2_TAIL) && parts.next().is_none() {
            return Some(MarkForm::K2);
        }
        return in_branch(rest).then_some(MarkForm::K1);
    }
    sid.strip_prefix("S-1-9-")
        .is_some_and(in_branch)
        .then_some(MarkForm::K3)
}

#[cfg(test)]
mod tests {
    use super::{ISSUED_FORM, MarkForm, form_of, is_loop_name, loop_mark, mark};

    const OWNER: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";

    /// The values are those of the entry service's own test.
    /// ´test:unit:loop-marks-equal-the-fixed-values-of-the-entry-service´
    #[test]
    fn loop_marks_equal_the_fixed_values_of_the_entry_service() {
        for (form, expected) in [
            (
                MarkForm::K1,
                "S-1-5-21-1468162813-1803144781-1937722742-1517906693-1926159275-2750272521-742449260",
            ),
            (
                MarkForm::K2,
                "S-1-5-21-1517906693-1926159275-2750272521-2918273645",
            ),
            (
                MarkForm::K3,
                "S-1-9-1468162813-1803144781-1937722742-1517906693-1926159275-2750272521-742449260",
            ),
        ] {
            let mark = loop_mark(form, OWNER, "example-loop").expect("mark");
            assert_eq!(mark, expected);
            assert_eq!(form_of(&mark), Some(form));
            assert_ne!(loop_mark(form, OWNER, "example-loop-2"), Some(mark.clone()));
            assert_ne!(loop_mark(form, "S-1-5-18", "example-loop"), Some(mark));
        }
    }

    /// The values are those of the entry service's own test. A helper's mark differs from
    /// the mark of its loop, so neither stands for the other.
    /// ´test:unit:helper-marks-equal-the-fixed-values-of-the-entry-service´
    #[test]
    fn helper_marks_equal_the_fixed_values_of_the_entry_service() {
        for (form, expected) in [
            (
                MarkForm::K1,
                "S-1-5-21-1468162813-1803144781-1937722742-1060723365-761140388-4244053825-1416606775",
            ),
            (
                MarkForm::K2,
                "S-1-5-21-1060723365-761140388-4244053825-2918273645",
            ),
            (
                MarkForm::K3,
                "S-1-9-1468162813-1803144781-1937722742-1060723365-761140388-4244053825-1416606775",
            ),
        ] {
            let helper = mark(form, &["helper", OWNER, "example-loop", "example-helper"]);
            assert_eq!(helper, expected);
            assert_eq!(form_of(&helper), Some(form));
            assert_ne!(loop_mark(form, OWNER, "example-loop"), Some(helper));
        }
    }

    /// A registered form is the measured one. Taking the registration back needs no
    /// change here, because every operation refuses without one.
    /// ´test:unit:registered-mark-form-is-the-measured-one´
    #[test]
    fn registered_mark_form_is_the_measured_one() {
        assert!(matches!(ISSUED_FORM, None | Some(MarkForm::K1)));
    }

    /// ´test:unit:mark-recognition-covers-the-branch-and-nothing-else´
    #[test]
    fn mark_recognition_covers_the_branch_and_nothing_else() {
        for foreign in [
            "",
            OWNER,
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-9-1468162813-1803144781",
            "S-1-5-21-1468162813-1803144781-19377227421-7",
            "S-1-5-21-1-2-3-2918273645-4",
            "S-1-5-80-1468162813-1803144781-1937722742-7",
        ] {
            assert_eq!(form_of(foreign), None, "{foreign}");
        }
        // The mark of a helper, and a length that no form has.
        for (own, form) in [
            (
                "S-1-9-1468162813-1803144781-1937722742-1060723365-761140388-4244053825-1416606775",
                MarkForm::K3,
            ),
            (
                "S-1-5-21-1468162813-1803144781-1937722742-7-8",
                MarkForm::K1,
            ),
        ] {
            assert_eq!(form_of(own), Some(form), "{own}");
        }
    }

    /// ´test:unit:loop-mark-names-follow-the-rule-of-the-entry-service´
    #[test]
    fn loop_mark_names_follow_the_rule_of_the_entry_service() {
        let longest = "a".repeat(64);
        for name in ["a", "7", "0-loop", "com0", "com10", "console", &longest] {
            assert!(is_loop_name(name), "{name}");
        }
        let too_long = "a".repeat(65);
        for name in [
            "", "-a", "A", "a_b", "a.b", "a b", "a/b", "\u{e4}", "con", "nul", "com1", "lpt9",
            &too_long,
        ] {
            assert!(!is_loop_name(name), "{name}");
            assert_eq!(loop_mark(MarkForm::K1, OWNER, name), None, "{name}");
        }
    }
}
