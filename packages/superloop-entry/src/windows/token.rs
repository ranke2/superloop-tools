//! Reading tokens into plain facts, and mirroring a fresh token at its caller.

use super::handle::{adopt, last_error};
use super::program::record_size;
use super::security::SecurityDescriptor;
use super::sid::{Sid, text_of};
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use crate::token_facts::{Elevation, GrantFact, GroupFact, MirrorPlan, TokenFacts, TokenKind};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{HANDLE, LUID};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CreateRestrictedToken, DuplicateTokenEx, GetAce,
    GetSecurityDescriptorDacl, GetTokenInformation, LUID_AND_ATTRIBUTES, PSID, SID_AND_ATTRIBUTES,
    SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TOKEN_MANDATORY_POLICY,
    TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_STATISTICS, TokenDefaultDacl, TokenElevation,
    TokenElevationType, TokenElevationTypeDefault, TokenElevationTypeFull,
    TokenElevationTypeLimited, TokenGroups, TokenImpersonation, TokenImpersonationLevel,
    TokenIntegrityLevel, TokenIsAppContainer, TokenLinkedToken, TokenMandatoryPolicy, TokenOwner,
    TokenPrimary, TokenPrivileges, TokenRestrictedSids, TokenSessionId, TokenStatistics,
    TokenUIAccess, TokenUser,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, SE_GROUP_INTEGRITY, SE_GROUP_USE_FOR_DENY_ONLY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, OpenProcessToken, ProcessChildProcessPolicy,
};

/// Start of every SID that names an integrity level.
const INTEGRITY_BRANCH: &str = "S-1-16-";
/// `NoChildProcessCreation`, the lowest bit of the child process policy.
const NO_CHILD_PROCESSES: u32 = 1;

/// Read every fact of a token opened with `TOKEN_QUERY`.
///
/// The integrity label is split off the groups. `logon_type` stays `None` and
/// `children_forbidden` stays `false`, because neither is part of a token.
///
/// # Errors
/// Returns `caller-not-attested` when any fact is not readable.
pub fn facts(token: BorrowedHandle<'_>) -> Result<TokenFacts, Refusal> {
    read_facts(token).map_err(|refusal| not_attested(&refusal))
}

/// Read the token of a process and its child process policy at one handle.
///
/// # Errors
/// Returns `caller-not-attested` when any fact is not readable.
pub fn process_facts(process: BorrowedHandle<'_>) -> Result<TokenFacts, Refusal> {
    let token = of_process(process)?;
    let mut facts = facts(token.as_handle())?;
    facts.children_forbidden = children_forbidden(process)?;
    Ok(facts)
}

/// Token of a process, opened with `TOKEN_QUERY`.
///
/// # Errors
/// Returns `caller-not-attested` with the system value.
pub(super) fn of_process(process: BorrowedHandle<'_>) -> Result<OwnedHandle, Refusal> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is open and `token` receives one handle.
    #[allow(unsafe_code)]
    let done = unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &raw mut token) };
    if done == 0 {
        return Err(last_error(Word::CallerNotAttested));
    }
    // SAFETY: On success the call hands over an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe {
        adopt(token, Word::CallerNotAttested)
    }
}

/// Token that the system links with `token`. The system lets an ordinary reader only look
/// at it; a reader with the privilege of the system could start a process with it.
///
/// # Errors
/// Returns `token-mirror-failed` with the system value, also when there is none.
pub(super) fn linked(token: BorrowedHandle<'_>) -> Result<OwnedHandle, Refusal> {
    let mut linked = TOKEN_LINKED_TOKEN::default();
    let mut length = 0;
    // SAFETY: The class fills the writable record of the given size.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLinkedToken,
            (&raw mut linked).cast(),
            record_size::<TOKEN_LINKED_TOKEN>(),
            &raw mut length,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    // SAFETY: The successful call handed the handle over.
    #[allow(unsafe_code)]
    unsafe {
        adopt(linked.LinkedToken, Word::TokenMirrorFailed)
    }
}

/// Whether a process or a thread can act with `token`: it is a primary token, or its
/// level admits more than identification.
///
/// # Errors
/// Returns `caller-not-attested` when kind or level is not readable.
pub(super) fn can_act(token: BorrowedHandle<'_>) -> Result<bool, Refusal> {
    let (kind, _) = Information::statistics(token)?;
    Ok(kind == TokenKind::Primary
        || Information::number(token, TokenImpersonationLevel)?.cast_signed()
            >= SecurityImpersonation)
}

/// Facts of this process.
///
/// # Errors
/// Returns `caller-not-attested` when any fact is not readable.
pub fn current_facts() -> Result<TokenFacts, Refusal> {
    // SAFETY: The pseudo handle of this process is valid without end and is never
    // closed through a borrow.
    #[allow(unsafe_code)]
    let process = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
    process_facts(process)
}

/// Turn a fresh logon token into a primary token by `plan`.
///
/// The caller of this function checks the result against its conditions; this
/// function only applies the plan.
///
/// # Errors
/// Returns `token-mirror-failed` with the system value of the failed change.
pub fn mirror(fresh: OwnedHandle, plan: &MirrorPlan) -> Result<OwnedHandle, Refusal> {
    follow_plan(fresh, plan).map_err(|refusal| Refusal {
        os: refusal.os,
        ..Word::TokenMirrorFailed.into()
    })
}

/// A failed step drops the unfinished token, so none leaves this function.
fn follow_plan(fresh: OwnedHandle, plan: &MirrorPlan) -> Result<OwnedHandle, Refusal> {
    let primary = primary_copy(fresh.as_handle())?;
    drop(fresh);
    let token = restricted_copy(primary.as_handle(), plan)?;
    apply_plan(token.as_handle(), plan)?;
    Ok(token)
}

/// One value of a system identifier.
#[must_use]
pub const fn luid_value(luid: LUID) -> u64 {
    ((luid.HighPart.cast_unsigned() as u64) << 32) | luid.LowPart as u64
}

/// System identifier of a value from [`luid_value`].
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "both halves are taken apart on purpose"
)]
pub const fn luid_of(value: u64) -> LUID {
    LUID {
        LowPart: value as u32,
        HighPart: ((value >> 32) as u32).cast_signed(),
    }
}

/// Keep the system value of a failed reading under the word for its meaning.
fn not_attested(refusal: &Refusal) -> Refusal {
    Refusal {
        os: refusal.os,
        ..Word::CallerNotAttested.into()
    }
}

fn read_facts(token: BorrowedHandle<'_>) -> Result<TokenFacts, Refusal> {
    let user = Information::variable(token, TokenUser)?.sid_with_attributes(0)?;
    let (kind, logon_session) = Information::statistics(token)?;
    let groups = Information::variable(token, TokenGroups)?
        .groups()?
        .into_iter()
        .filter(|group| group.attributes & SE_GROUP_INTEGRITY.cast_unsigned() == 0)
        .collect();
    let elevation = Information::number(token, TokenElevationType)?.cast_signed();
    let elevation = [
        (TokenElevationTypeDefault, Elevation::Default),
        (TokenElevationTypeFull, Elevation::Full),
        (TokenElevationTypeLimited, Elevation::Limited),
    ]
    .into_iter()
    .find_map(|(value, meaning)| (value == elevation).then_some(meaning))
    .ok_or_else(|| Refusal::from(Word::CallerNotAttested))?;
    Ok(TokenFacts {
        user: user.sid,
        user_deny_only: user.attributes & SE_GROUP_USE_FOR_DENY_ONLY.cast_unsigned() != 0,
        groups,
        privileges: Information::variable(token, TokenPrivileges)?.privileges()?,
        logon_session,
        logon_type: None,
        session: Information::number(token, TokenSessionId)?,
        integrity: integrity(token)?,
        mandatory_policy: Information::number(token, TokenMandatoryPolicy)?,
        elevated: Information::number(token, TokenElevation)? != 0,
        elevation,
        app_container: Information::number(token, TokenIsAppContainer)? != 0,
        restricting_sids: Information::variable(token, TokenRestrictedSids)?.count()?,
        ui_access: Information::number(token, TokenUIAccess)? != 0,
        children_forbidden: false,
        kind,
        owner: Information::variable(token, TokenOwner)?.owner()?,
        default_access: Information::variable(token, TokenDefaultDacl)?.default_access()?,
    })
}

/// Integrity level from the last part of its SID.
fn integrity(token: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    let label = Information::variable(token, TokenIntegrityLevel)?.sid_with_attributes(0)?;
    label
        .sid
        .as_str()
        .strip_prefix(INTEGRITY_BRANCH)
        .and_then(|level| level.parse().ok())
        .ok_or_else(|| Word::CallerNotAttested.into())
}

/// Whether the policy of `process` forbids child processes.
fn children_forbidden(process: BorrowedHandle<'_>) -> Result<bool, Refusal> {
    let mut flags = 0_u32;
    // SAFETY: The policy is one 32-bit value, and pointer and size describe `flags`.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetProcessMitigationPolicy(
            process.as_raw_handle(),
            ProcessChildProcessPolicy,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::CallerNotAttested));
    }
    Ok(flags & NO_CHILD_PROCESSES != 0)
}

/// Answer of the system about a token. SIDs and lists lie inside the buffer and
/// are addressed by pointers from the system.
struct Information {
    /// Whole units of eight bytes keep every inner structure aligned.
    buffer: Vec<u64>,
    /// Bytes that the system wrote.
    length: usize,
}

impl Information {
    /// Ask for an answer whose size the system names.
    fn variable(
        token: BorrowedHandle<'_>,
        class: TOKEN_INFORMATION_CLASS,
    ) -> Result<Self, Refusal> {
        let mut needed = 0;
        // SAFETY: A null buffer of no length only asks for the needed size.
        #[allow(unsafe_code)]
        let done = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                std::ptr::null_mut(),
                0,
                &raw mut needed,
            )
        };
        if done != 0 || needed == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        Self::read(token, class, needed)
    }

    /// Ask for an answer of exactly `size` bytes, or of at most as many.
    fn read(
        token: BorrowedHandle<'_>,
        class: TOKEN_INFORMATION_CLASS,
        size: u32,
    ) -> Result<Self, Refusal> {
        let mut buffer = vec![0_u64; (size as usize).div_ceil(size_of::<u64>())];
        let mut length = 0;
        // SAFETY: `buffer` holds at least `size` writable bytes.
        #[allow(unsafe_code)]
        let done = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                size,
                &raw mut length,
            )
        };
        if done == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        if length > size {
            return Err(Word::CallerNotAttested.into());
        }
        Ok(Self {
            buffer,
            length: length as usize,
        })
    }

    /// Answer that is one 32-bit value.
    fn number(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> Result<u32, Refusal> {
        Self::read(token, class, 4)?.head()
    }

    /// Kind and logon session.
    fn statistics(token: BorrowedHandle<'_>) -> Result<(TokenKind, u64), Refusal> {
        let size = u32::try_from(size_of::<TOKEN_STATISTICS>())
            .map_err(|_| Refusal::from(Word::Internal))?;
        let answer = Self::read(token, TokenStatistics, size)?;
        // SAFETY: The structure consists of integers.
        #[allow(unsafe_code)]
        let statistics: TOKEN_STATISTICS = unsafe { answer.at(0) }?;
        let kind = if statistics.TokenType == TokenPrimary {
            TokenKind::Primary
        } else if statistics.TokenType == TokenImpersonation {
            TokenKind::Impersonation
        } else {
            return Err(Word::CallerNotAttested.into());
        };
        Ok((kind, luid_value(statistics.AuthenticationId)))
    }

    /// Copy the value at `offset`, or refuse when it exceeds the answer.
    ///
    /// # Safety
    /// Every bit pattern is a valid `T`: integers and raw pointers only.
    #[allow(unsafe_code)]
    unsafe fn at<T: Copy>(&self, offset: usize) -> Result<T, Refusal> {
        let end = offset.checked_add(size_of::<T>());
        if end.is_none_or(|end| end > self.length) {
            return Err(Word::CallerNotAttested.into());
        }
        // SAFETY: The value lies inside the initialized buffer, no alignment is
        // assumed, and the caller names a type without invalid patterns.
        Ok(unsafe {
            self.buffer
                .as_ptr()
                .byte_add(offset)
                .cast::<T>()
                .read_unaligned()
        })
    }

    /// First 32-bit value.
    fn head(&self) -> Result<u32, Refusal> {
        // SAFETY: Every pattern is a `u32`.
        #[allow(unsafe_code)]
        unsafe {
            self.at(0)
        }
    }

    /// Number of entries of a list.
    fn count(&self) -> Result<usize, Refusal> {
        Ok(self.head()? as usize)
    }

    /// SID and attributes at `offset`.
    fn sid_with_attributes(&self, offset: usize) -> Result<GroupFact, Refusal> {
        // SAFETY: The structure is one raw pointer and one integer.
        #[allow(unsafe_code)]
        let entry: SID_AND_ATTRIBUTES = unsafe { self.at(offset) }?;
        Ok(GroupFact {
            sid: self.sid(entry.Sid)?,
            attributes: entry.Attributes,
        })
    }

    /// Text of a SID that the answer points to.
    fn sid(&self, sid: PSID) -> Result<SidText, Refusal> {
        if !self.contains(sid) {
            return Err(Word::CallerNotAttested.into());
        }
        // SAFETY: The system wrote the SID into this buffer, which is still owned.
        #[allow(unsafe_code)]
        unsafe {
            text_of(sid)
        }
    }

    /// Whether `pointer` leads into the answer.
    fn contains(&self, pointer: *const c_void) -> bool {
        pointer
            .addr()
            .checked_sub(self.buffer.as_ptr().addr())
            .is_some_and(|offset| offset < self.length)
    }

    fn groups(&self) -> Result<Vec<GroupFact>, Refusal> {
        (0..self.count()?)
            .map(|index| {
                self.sid_with_attributes(
                    offset_of!(TOKEN_GROUPS, Groups) + index * size_of::<SID_AND_ATTRIBUTES>(),
                )
            })
            .collect()
    }

    fn privileges(&self) -> Result<Vec<u64>, Refusal> {
        (0..self.count()?)
            .map(|index| {
                let offset = offset_of!(TOKEN_PRIVILEGES, Privileges)
                    + index * size_of::<LUID_AND_ATTRIBUTES>();
                // SAFETY: The structure consists of integers.
                #[allow(unsafe_code)]
                let entry: LUID_AND_ATTRIBUTES = unsafe { self.at(offset) }?;
                Ok(luid_value(entry.Luid))
            })
            .collect()
    }

    fn owner(&self) -> Result<SidText, Refusal> {
        // SAFETY: The structure is one raw pointer.
        #[allow(unsafe_code)]
        let owner: TOKEN_OWNER = unsafe { self.at(0) }?;
        self.sid(owner.Owner)
    }

    /// Entries of the default access list; `None` for an absent list.
    fn default_access(&self) -> Result<Option<Vec<GrantFact>>, Refusal> {
        // SAFETY: The structure is one raw pointer.
        #[allow(unsafe_code)]
        let list: TOKEN_DEFAULT_DACL = unsafe { self.at(0) }?;
        if list.DefaultDacl.is_null() {
            return Ok(None);
        }
        if !self.contains(list.DefaultDacl.cast()) {
            return Err(Word::CallerNotAttested.into());
        }
        // SAFETY: The system wrote the list into this buffer, which is still owned.
        #[allow(unsafe_code)]
        let count = unsafe { (*list.DefaultDacl).AceCount };
        (0..u32::from(count))
            .map(|index| self.grant(list.DefaultDacl, index))
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Entry `index` of a list in this answer. Every kind but a plain allowing
    /// entry becomes a grant of nothing, which no expected list contains.
    fn grant(&self, list: *const ACL, index: u32) -> Result<GrantFact, Refusal> {
        let mut entry = std::ptr::null_mut();
        // SAFETY: `list` is a valid access list and `entry` receives one pointer.
        #[allow(unsafe_code)]
        let done = unsafe { GetAce(list, index, &raw mut entry) };
        if done == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: Header and mask start every entry kind of a token's list.
        #[allow(unsafe_code)]
        let (header, mask) = unsafe { ((*entry).Header, (*entry).Mask) };
        let plain = u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE && header.AceFlags == 0;
        if !plain {
            return Ok(GrantFact {
                sid: SidText::parse("S-1-0-0").map_err(|_| Refusal::from(Word::Internal))?,
                mask: 0,
            });
        }
        // SAFETY: The SID of a plain allowing entry starts at this field.
        #[allow(unsafe_code)]
        let sid = unsafe { &raw mut (*entry).SidStart };
        Ok(GrantFact {
            sid: self.sid(sid.cast())?,
            mask,
        })
    }
}

/// Primary token with the content of `token` and the rights that the later steps
/// and the start need. The handle is not inheritable.
fn primary_copy(token: BorrowedHandle<'_>) -> Result<OwnedHandle, Refusal> {
    let access = TOKEN_QUERY
        | TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    let mut copy: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` is open, no attributes are passed, and `copy` receives one
    // handle.
    #[allow(unsafe_code)]
    let done = unsafe {
        DuplicateTokenEx(
            token.as_raw_handle(),
            access,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &raw mut copy,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    // SAFETY: On success the call hands over an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe {
        adopt(copy, Word::TokenMirrorFailed)
    }
}

/// Copy of `token` with the groups of the plan deny-only and without its
/// privileges. Neither change can be taken back.
fn restricted_copy(token: BorrowedHandle<'_>, plan: &MirrorPlan) -> Result<OwnedHandle, Refusal> {
    let sids = plan
        .disable
        .iter()
        .map(Sid::from_text)
        .collect::<Result<Vec<_>, _>>()?;
    let disable: Vec<_> = sids
        .iter()
        .map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid.as_ptr(),
            Attributes: 0,
        })
        .collect();
    let delete: Vec<_> = plan
        .delete_privileges
        .iter()
        .map(|privilege| LUID_AND_ATTRIBUTES {
            Luid: luid_of(*privilege),
            Attributes: 0,
        })
        .collect();
    let mut copy: HANDLE = std::ptr::null_mut();
    // SAFETY: Both lists and the SIDs outlive the call, each count is the length of
    // its list, and `copy` receives one handle.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            0,
            entry_count(&disable)?,
            pointer_or_null(&disable),
            entry_count(&delete)?,
            pointer_or_null(&delete),
            0,
            std::ptr::null(),
            &raw mut copy,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    // SAFETY: On success the call hands over an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe {
        adopt(copy, Word::TokenMirrorFailed)
    }
}

fn entry_count<T>(entries: &[T]) -> Result<u32, Refusal> {
    u32::try_from(entries.len()).map_err(|_| Word::TokenMirrorFailed.into())
}

/// An absent list is null; the pointer of an empty slice leads nowhere.
const fn pointer_or_null<T>(entries: &[T]) -> *const T {
    if entries.is_empty() {
        std::ptr::null()
    } else {
        entries.as_ptr()
    }
}

/// Set the single values of the plan.
fn apply_plan(token: BorrowedHandle<'_>, plan: &MirrorPlan) -> Result<(), Refusal> {
    let level = SidText::parse(&format!("{INTEGRITY_BRANCH}{}", plan.integrity))
        .map_err(|_| Refusal::from(Word::Internal))?;
    let level = Sid::from_text(&level)?;
    let owner = Sid::from_text(&plan.owner)?;
    let rule = access_rule(&plan.default_access)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: level.as_ptr(),
            Attributes: SE_GROUP_INTEGRITY.cast_unsigned(),
        },
    };
    let policy = TOKEN_MANDATORY_POLICY {
        Policy: plan.mandatory_policy,
    };
    let owner = TOKEN_OWNER {
        Owner: owner.as_ptr(),
    };
    let access = TOKEN_DEFAULT_DACL {
        DefaultDacl: access_list(&rule)?,
    };
    // SAFETY: Each value has the structure of its class, and `level`, `owner` and
    // `rule` keep everything alive that the values point to.
    #[allow(unsafe_code)]
    unsafe {
        set(token, TokenIntegrityLevel, &label)?;
        set(token, TokenMandatoryPolicy, &policy)?;
        set(token, TokenSessionId, &plan.session)?;
        set(token, TokenOwner, &owner)?;
        set(token, TokenDefaultDacl, &access)
    }
}

/// Set one value of a token.
///
/// # Safety
/// `T` is the structure of `class`, and its pointers lead to live, valid data.
#[allow(unsafe_code)]
unsafe fn set<T>(
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
    value: &T,
) -> Result<(), Refusal> {
    let size = u32::try_from(size_of::<T>()).map_err(|_| Refusal::from(Word::Internal))?;
    // SAFETY: Pointer and size describe `value`; the caller names its class.
    let done = unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::from_ref(value).cast(),
            size,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    Ok(())
}

/// Descriptor whose access list has exactly the entries `grants`, in order.
fn access_rule(grants: &[GrantFact]) -> Result<SecurityDescriptor, Refusal> {
    let entries: String = grants
        .iter()
        .map(|grant| format!("(A;;{:#x};;;{})", grant.mask, grant.sid))
        .collect::<Vec<_>>()
        .concat();
    SecurityDescriptor::from_sddl(&format!("D:{entries}"))
}

/// Access list inside `rule`. An absent list would admit everyone and is refused.
fn access_list(rule: &SecurityDescriptor) -> Result<*mut ACL, Refusal> {
    let mut present = 0;
    let mut defaulted = 0;
    let mut list = std::ptr::null_mut();
    // SAFETY: `rule` is a valid descriptor and the three places receive one value
    // each.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetSecurityDescriptorDacl(
            rule.as_ptr(),
            &raw mut present,
            &raw mut list,
            &raw mut defaulted,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    if present == 0 || list.is_null() {
        return Err(Word::TokenMirrorFailed.into());
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::{current_facts, luid_of, luid_value, mirror, process_facts};
    use crate::entry_mark::{ISSUED_FORM, LoopName, marks};
    use crate::refusal::Word;
    use crate::token_facts::{GroupFact, TokenFacts, TokenKind, mirror_plan};
    use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn own_token() -> OwnedHandle {
        let mut token = std::ptr::null_mut();
        // SAFETY: The pseudo handle is valid and `token` receives one handle that
        // nothing else owns.
        #[allow(unsafe_code)]
        unsafe {
            let access = TOKEN_QUERY | TOKEN_DUPLICATE;
            let done = OpenProcessToken(GetCurrentProcess(), access, &raw mut token);
            assert_ne!(done, 0);
            OwnedHandle::from_raw_handle(token)
        }
    }

    /// ´test:unit:own-process-has-complete-token-facts´
    #[test]
    fn own_process_has_complete_token_facts() {
        let facts = current_facts().expect("facts");
        assert!(facts.user.as_str().starts_with("S-1-5-"));
        assert_eq!(facts.kind, TokenKind::Primary);
        assert!(!facts.user_deny_only);
        assert!(!facts.app_container);
        assert!(!facts.children_forbidden);
        assert!(facts.logon_type.is_none());
        assert!(facts.groups.iter().any(GroupFact::is_active));
        assert!(
            facts
                .groups
                .iter()
                .all(|group| !group.sid.as_str().starts_with("S-1-16-"))
        );
        assert_ne!(facts.privileges, [] as [u64; 0]);
        assert!(facts.default_access.is_some_and(|list| !list.is_empty()));
    }

    /// ´test:unit:handle-without-a-token-is-not-attested´
    #[test]
    fn handle_without_a_token_is_not_attested() {
        let file = std::fs::File::open(std::env::current_exe().expect("program")).expect("file");
        let refusal = process_facts(file.as_handle()).expect_err("no process");
        assert_eq!(refusal.word, Word::CallerNotAttested);
        assert!(refusal.os.is_some());
    }

    /// The parts of the plan that need no system privilege, checked at a copy of
    /// the own token. Setting policy and session needs the service, so the whole
    /// mirroring refuses by name here.
    /// ´test:unit:mirroring-applies-the-plan-or-refuses-by-name´
    #[test]
    fn mirroring_applies_the_plan_or_refuses_by_name() {
        let caller = current_facts().expect("facts");
        let name = LoopName::parse("example-loop").expect("loop");
        let marks = marks(ISSUED_FORM, &caller.user, &name, None);
        let mut plan = mirror_plan(&caller, &caller, &marks);
        let everyone = crate::entry_mark::SidText::parse("S-1-1-0").expect("SID");
        plan.disable.push(everyone.clone());
        plan.delete_privileges = caller.privileges;
        let copy = super::primary_copy(own_token().as_handle()).expect("copy");
        let restricted = super::restricted_copy(copy.as_handle(), &plan).expect("restricted");
        let result: TokenFacts = super::facts(restricted.as_handle()).expect("facts");
        assert!(result.group(&everyone).is_some_and(GroupFact::is_deny_only));
        assert_eq!(result.privileges, [] as [u64; 0]);
        assert_eq!(result.kind, TokenKind::Primary);
        match mirror(own_token(), &plan) {
            Ok(token) => {
                let result = super::facts(token.as_handle()).expect("facts");
                assert_eq!(result.default_access, Some(plan.default_access));
                assert_eq!(result.owner, plan.owner);
            }
            Err(refusal) => {
                assert_eq!(refusal.word, Word::TokenMirrorFailed);
                assert!(refusal.os.is_some());
            }
        }
    }

    /// ´test:unit:default-access-list-has-exactly-the-planned-entries´
    #[test]
    fn default_access_list_has_exactly_the_planned_entries() {
        let caller = current_facts().expect("facts");
        let name = LoopName::parse("example-loop").expect("loop");
        let marks = marks(ISSUED_FORM, &caller.user, &name, None);
        let plan = mirror_plan(&caller, &caller, &marks);
        let rule = super::access_rule(&plan.default_access).expect("rule");
        let access = super::TOKEN_DEFAULT_DACL {
            DefaultDacl: super::access_list(&rule).expect("list"),
        };
        let copy = super::primary_copy(own_token().as_handle()).expect("copy");
        // SAFETY: The value has the structure of its class and `rule` is alive.
        #[allow(unsafe_code)]
        let set = unsafe { super::set(copy.as_handle(), super::TokenDefaultDacl, &access) };
        set.expect("default access list");
        let result = super::facts(copy.as_handle()).expect("facts");
        assert_eq!(result.default_access, Some(plan.default_access));
    }

    /// ´test:unit:system-identifier-survives-its-value´
    #[test]
    fn system_identifier_survives_its_value() {
        for value in [0, 1, 0xffff_ffff, 0x1_0000_0000, u64::MAX] {
            assert_eq!(luid_value(luid_of(value)), value);
        }
    }
}
