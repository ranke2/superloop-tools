//! Local user accounts between name and SID.

use super::handle::last_error;
use super::sid::{Sid, text_of};
use super::wide;
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::Security::{
    LookupAccountNameW, LookupAccountSidW, SECURITY_MAX_SID_SIZE, SidTypeUser,
};
use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;

/// Room for an account, domain or host name with its closing NUL. A longer name
/// is refused by the lookup.
const NAME_UNITS: u32 = 257;
/// Whole units of four bytes keep the binary SID aligned.
const SID_UNITS: usize = SECURITY_MAX_SID_SIZE as usize / 4;
/// Start of every SID that an account database issues.
const ACCOUNT_BRANCH: &str = "S-1-5-21-";

/// SID of the local user account `name`, looked up as `<host>\<name>`.
///
/// # Errors
/// Returns `owner-not-local` when the name is no user account of this host.
pub fn local_user(name: &str) -> Result<SidText, Refusal> {
    // A separator would name another domain than this host.
    if name.is_empty() || name.contains(['\\', '/', '@']) {
        return Err(Word::OwnerNotLocal.into());
    }
    let host = host_name()?;
    let account = wide::terminated(format!("{host}\\{name}"))?;
    let mut sid = [0_u32; SID_UNITS];
    let mut sid_size = SECURITY_MAX_SID_SIZE;
    let mut domain = Name::new();
    let mut kind = 0;
    // SAFETY: `account` is NUL-terminated, every size describes its buffer, and
    // all buffers outlive the call.
    #[allow(unsafe_code)]
    let done = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_size,
            domain.units.as_mut_ptr(),
            &raw mut domain.length,
            &raw mut kind,
        )
    };
    if done == 0 {
        return Err(last_error(Word::OwnerNotLocal));
    }
    // SAFETY: On success `sid` holds a valid SID and is still owned.
    #[allow(unsafe_code)]
    let sid = unsafe { text_of(sid.as_mut_ptr().cast()) }?;
    local_account(kind, &domain.text()?, &host, &sid)?;
    Ok(sid)
}

/// Account name of `sid`, without its domain.
///
/// # Errors
/// Returns `owner-not-local` when the SID is no user account of this host.
pub fn user_name(sid: &SidText) -> Result<String, Refusal> {
    let binary = Sid::from_text(sid)?;
    let mut name = Name::new();
    let mut domain = Name::new();
    let mut kind = 0;
    // SAFETY: `binary` holds a valid SID, every size describes its buffer, and all
    // buffers outlive the call.
    #[allow(unsafe_code)]
    let done = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            binary.as_ptr(),
            name.units.as_mut_ptr(),
            &raw mut name.length,
            domain.units.as_mut_ptr(),
            &raw mut domain.length,
            &raw mut kind,
        )
    };
    if done == 0 {
        return Err(last_error(Word::OwnerNotLocal));
    }
    local_account(kind, &domain.text()?, &host_name()?, sid)?;
    name.text()
}

/// Admit a user whose domain is this host and whose SID an account database
/// issued.
fn local_account(kind: i32, domain: &str, host: &str, sid: &SidText) -> Result<(), Refusal> {
    let local = kind == SidTypeUser
        && domain.to_lowercase() == host.to_lowercase()
        && sid.as_str().starts_with(ACCOUNT_BRANCH);
    if local {
        Ok(())
    } else {
        Err(Word::OwnerNotLocal.into())
    }
}

/// Name of this host in the form that account domains use.
fn host_name() -> Result<String, Refusal> {
    let mut name = Name::new();
    // SAFETY: The length describes the buffer.
    #[allow(unsafe_code)]
    let done = unsafe { GetComputerNameW(name.units.as_mut_ptr(), &raw mut name.length) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    name.text()
}

/// Buffer for one name; the calls replace the size by the length without NUL.
struct Name {
    units: [u16; NAME_UNITS as usize],
    length: u32,
}

impl Name {
    const fn new() -> Self {
        Self {
            units: [0; NAME_UNITS as usize],
            length: NAME_UNITS,
        }
    }

    fn text(&self) -> Result<String, Refusal> {
        let units = self
            .units
            .get(..self.length as usize)
            .ok_or_else(|| Refusal::from(Word::Internal))?;
        wide::exact(&OsString::from_wide(units)).map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::{local_account, local_user, user_name};
    use crate::entry_mark::SidText;
    use crate::refusal::Word;
    use windows_sys::Win32::Security::{SidTypeGroup, SidTypeUser};

    /// ´test:unit:only-users-of-this-host-are-local´
    #[test]
    fn only_users_of_this_host_are_local() {
        let user = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1001").expect("SID");
        let system = SidText::parse("S-1-5-18").expect("SID");
        assert!(local_account(SidTypeUser, "Host", "HOST", &user).is_ok());
        for (kind, domain, sid) in [
            (SidTypeGroup, "HOST", &user),
            (SidTypeUser, "OTHER", &user),
            (SidTypeUser, "HOST", &system),
        ] {
            let refusal = local_account(kind, domain, "HOST", sid).expect_err(domain);
            assert_eq!(refusal.word, Word::OwnerNotLocal);
        }
    }

    /// ´test:unit:foreign-and-qualified-accounts-are-refused´
    #[test]
    fn foreign_and_qualified_accounts_are_refused() {
        let system = SidText::parse("S-1-5-18").expect("SID");
        let refusal = user_name(&system).expect_err("system account");
        assert_eq!(refusal.word, Word::OwnerNotLocal);
        for name in [
            "",
            "other\\name",
            "name@example.org",
            "no such account name",
        ] {
            let refusal = local_user(name).expect_err(name);
            assert_eq!(refusal.word, Word::OwnerNotLocal, "{name}");
        }
    }
}
