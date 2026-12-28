//! The three ordered entry strengths and their comparison.

use std::fmt;

/// What separates a loop from the other programs of its owner.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Strength {
    /// No separation; one kill unit.
    Owner,
    /// The area is closed while no entry is open.
    Lock,
    /// Only the entered process and its children carry the mark.
    Service,
}

impl Strength {
    /// Name in arguments and messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Lock => "lock",
            Self::Service => "service",
        }
    }

    /// Read the exact name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Owner, Self::Lock, Self::Service]
            .into_iter()
            .find(|strength| strength.as_str() == text)
    }
}

impl fmt::Display for Strength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A command found a weaker strength than it needs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("identity-strength-insufficient: {command} requires {needed}, found {held}")]
pub struct StrengthInsufficient {
    /// Refused command.
    pub command: String,
    /// Strength the command needs.
    pub needed: Strength,
    /// Strength the process holds.
    pub held: Strength,
}

/// Admit `command` only at the needed strength or a stronger one.
///
/// # Errors
/// Names the command and both strengths when `held` is weaker than `needed`.
pub fn require(
    command: &str,
    needed: Strength,
    held: Strength,
) -> Result<(), StrengthInsufficient> {
    if held >= needed {
        return Ok(());
    }
    Err(StrengthInsufficient {
        command: command.to_owned(),
        needed,
        held,
    })
}

#[cfg(test)]
mod tests {
    use super::{Strength, require};

    /// ´test:unit:each-strength-against-each´
    #[test]
    fn each_strength_against_each() {
        let ordered = [Strength::Owner, Strength::Lock, Strength::Service];
        for (needed_rank, needed) in ordered.into_iter().enumerate() {
            assert_eq!(Strength::parse(needed.as_str()), Some(needed));
            for (held_rank, held) in ordered.into_iter().enumerate() {
                assert_eq!(
                    require("read", needed, held).is_ok(),
                    held_rank >= needed_rank
                );
            }
        }
        assert_eq!(
            require("read", Strength::Service, Strength::Lock)
                .expect_err("weaker")
                .to_string(),
            "identity-strength-insufficient: read requires service, found lock"
        );
        assert_eq!(Strength::parse("Service"), None);
    }
}
