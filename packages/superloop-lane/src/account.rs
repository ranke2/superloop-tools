//! Accounts and access rules. Unix names an account by number and grants access
//! by mode; Windows names a role and an access rule.

#[cfg(windows)]
use crate::error::LaneError;

/// A numeric Unix account.
#[cfg(unix)]
pub type Account = u32;

/// Read the effective account of the calling process.
#[cfg(unix)]
#[must_use]
pub fn caller() -> Account {
    nix::unistd::Uid::effective().as_raw()
}

/// Name the role of the calling process, whose identity the platform layer derives.
#[cfg(windows)]
#[must_use]
pub const fn caller() -> Account {
    Account::Owner
}

/// The role of an account. The platform layer derives the identity from the role
/// when it is needed; no record stores an identity.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    Owner,
    Loop,
    Workers,
    Run,
}

/// The access rule that takes the place of a Unix mode.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRule {
    /// Only the owner has access.
    OwnerOnly,
    /// The owner writes; one named group of accounts reads.
    OwnerAndReaders,
    /// Others pass through the directory without listing it.
    Traverse,
    /// A group adds entries and removes only its own.
    DropBox,
    /// Every account reads; only the owner writes.
    PublicRead,
}

#[cfg(windows)]
impl AccessRule {
    /// Name the access rule of a Unix mode.
    ///
    /// # Errors
    ///
    /// Refuses every mode without a named rule; no neighbouring rule is chosen.
    pub fn for_mode(mode: u32) -> Result<Self, LaneError> {
        match mode {
            0o600 | 0o700 => Ok(Self::OwnerOnly),
            0o640 | 0o750 => Ok(Self::OwnerAndReaders),
            0o711 => Ok(Self::Traverse),
            0o1770 => Ok(Self::DropBox),
            0o644 | 0o755 => Ok(Self::PublicRead),
            _ => Err(LaneError::input(
                "access-rule",
                format!("mode {mode:04o} has no named access rule"),
            )),
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::AccessRule;

    /// # Panics
    /// Panics if a mode maps to another rule or an unnamed mode is accepted.
    /// ´test:unit:windows-modes-map-to-named-access-rules-only´
    #[test]
    fn windows_modes_map_to_named_access_rules_only() {
        for (mode, rule) in [
            (0o600, AccessRule::OwnerOnly),
            (0o700, AccessRule::OwnerOnly),
            (0o640, AccessRule::OwnerAndReaders),
            (0o750, AccessRule::OwnerAndReaders),
            (0o711, AccessRule::Traverse),
            (0o1770, AccessRule::DropBox),
            (0o644, AccessRule::PublicRead),
            (0o755, AccessRule::PublicRead),
        ] {
            assert_eq!(AccessRule::for_mode(mode).expect("named mode"), rule);
        }
        for mode in [0, 0o400, 0o660, 0o770, 0o777, 0o1777, 0o4755] {
            let error = AccessRule::for_mode(mode).expect_err("unnamed mode");
            assert_eq!((error.status, error.kind), (2, "access-rule"));
        }
    }
}
