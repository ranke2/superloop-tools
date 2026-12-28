//! Logon without password, and questions about logon sessions.

use super::accounts;
use super::handle::{adopt, last_error};
use super::sid::{Sid, text_of};
use super::token::{self, luid_of};
use super::wide;
use crate::PROGRAM;
use crate::entry_mark::{Marks, SidText};
use crate::refusal::{Refusal, Word};
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{HANDLE, LUID, NTSTATUS};
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_STRING, LSA_UNICODE_STRING, LsaDeregisterLogonProcess, LsaEnumerateLogonSessions,
    LsaFreeReturnBuffer, LsaGetLogonSessionData, LsaLogonUser, LsaLookupAuthenticationPackage,
    LsaRegisterLogonProcess, MSV1_0_S4U_LOGON, MsV1_0S4ULogon, SECURITY_LOGON_SESSION_DATA,
    SECURITY_LOGON_TYPE,
};
use windows_sys::Win32::Security::{
    AllocateLocallyUniqueId, QUOTA_LIMITS, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_SOURCE,
};
use windows_sys::Win32::System::SystemServices::{
    SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_LOGON_ID, SE_GROUP_MANDATORY,
};

/// Authentication package of local accounts.
const PACKAGE: &str = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
/// Name in the source field of every issued token.
const SOURCE: [u8; 8] = *b"slpentry";
/// Domain that stands for the accounts of this host.
const LOCAL_DOMAIN: &str = ".";
/// Loop mark, helper mark and logon SID of the caller.
const ADDITIONAL_GROUPS: usize = 3;
/// `STATUS_NO_SUCH_LOGON_SESSION`: the session ended after it was listed.
const SESSION_ENDED: u32 = 0xC000_005F;

/// Log `owner` on with the network type and the additional groups `marks`.
///
/// `caller_logon` is the attested logon SID of the caller; `None` only while
/// measuring. The registered logon process and every returned buffer end within
/// the call.
///
/// # Errors
/// Returns `logon-failed`, or `mark-refused` when the token lacks a mark, with
/// the NTSTATUS value, or `owner-not-local`.
pub fn passwordless_logon(
    owner: &SidText,
    marks: &Marks,
    caller_logon: Option<&SidText>,
) -> Result<OwnedHandle, Refusal> {
    let enabled =
        (SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED).cast_unsigned();
    let logon = enabled | SE_GROUP_LOGON_ID.cast_unsigned();
    let groups: Vec<_> = marks
        .iter()
        .map(|mark| (mark, enabled))
        .chain(caller_logon.map(|sid| (sid, logon)))
        .collect();
    let token = log_on(owner, SECURITY_LOGON_TYPE::Network, &groups)?;
    // The logon may succeed and drop a group, so the token itself answers.
    let facts = token::facts(token.as_handle()).map_err(|refusal| failed(refusal.os))?;
    if marks.iter().all(|mark| facts.has_active(mark)) {
        Ok(token)
    } else {
        Err(Word::MarkRefused.into())
    }
}

/// Log `owner` on with the type `kind` and without any additional group. Only the
/// measuring program asks this, to tell a refused logon from a refused group.
///
/// # Errors
/// Returns `logon-failed` with the NTSTATUS value, or `owner-not-local`.
pub fn plain_logon(owner: &SidText, kind: SECURITY_LOGON_TYPE) -> Result<OwnedHandle, Refusal> {
    log_on(owner, kind, &[])
}

/// Logon type of the logon session `session`.
///
/// # Errors
/// Returns `caller-not-attested` with the NTSTATUS value.
pub fn logon_type(session: u64) -> Result<u32, Refusal> {
    let data = session_data(luid_of(session))
        .map_err(|code| Refusal::with_os(Word::CallerNotAttested, code))?;
    Ok(data.get().LogonType)
}

/// Number of logon sessions of `owner`.
///
/// # Errors
/// Returns `internal` with the NTSTATUS value.
pub fn session_count(owner: &SidText) -> Result<usize, Refusal> {
    let mut number = 0;
    for session in sessions()? {
        let data = match session_data(session) {
            Ok(data) => data,
            Err(SESSION_ENDED) => continue,
            Err(code) => return Err(Refusal::with_os(Word::Internal, code)),
        };
        let sid = data.get().Sid;
        if sid.is_null() {
            continue;
        }
        // SAFETY: A present SID lies in the returned buffer, which is still owned.
        #[allow(unsafe_code)]
        let sid = unsafe { text_of(sid) }?;
        number += usize::from(sid == *owner);
    }
    Ok(number)
}

const fn failed(os: Option<u32>) -> Refusal {
    Refusal {
        word: Word::LogonFailed,
        detail: Word::LogonFailed.detail(),
        os,
    }
}

/// Refuse an unsuccessful NTSTATUS under `logon-failed`.
const fn logon_status(status: NTSTATUS) -> Result<(), Refusal> {
    if status == 0 {
        Ok(())
    } else {
        Err(failed(Some(status.cast_unsigned())))
    }
}

/// One logon of `owner` with `groups`, each a SID with its attributes.
fn log_on(
    owner: &SidText,
    kind: SECURITY_LOGON_TYPE,
    groups: &[(&SidText, u32)],
) -> Result<OwnedHandle, Refusal> {
    let account = accounts::user_name(owner)?;
    let request = LogonRequest::new(&account)?;
    let sids = groups
        .iter()
        .map(|(sid, _)| Sid::from_text(sid))
        .collect::<Result<Vec<_>, _>>()?;
    let mut entries = [SID_AND_ATTRIBUTES::default(); ADDITIONAL_GROUPS];
    if groups.len() > entries.len() {
        return Err(Word::Internal.into());
    }
    for ((entry, sid), (_, attributes)) in entries.iter_mut().zip(&sids).zip(groups) {
        *entry = SID_AND_ATTRIBUTES {
            Sid: sid.as_ptr(),
            Attributes: *attributes,
        };
    }
    let table = GroupTable {
        count: u32::try_from(groups.len()).map_err(|_| Refusal::from(Word::Internal))?,
        entries,
    };
    let source = TOKEN_SOURCE {
        SourceName: SOURCE.map(u8::cast_signed),
        SourceIdentifier: unique_identifier()?,
    };
    let process = LogonProcess::register()?;
    let package = process.package()?;
    process.log_on(
        kind,
        package,
        &request,
        (!groups.is_empty()).then_some(&table),
        &source,
    )
}

/// `TOKEN_GROUPS` with room for every additional group.
#[repr(C)]
struct GroupTable {
    count: u32,
    entries: [SID_AND_ATTRIBUTES; ADDITIONAL_GROUPS],
}

const _: () = assert!(
    std::mem::offset_of!(GroupTable, entries) == std::mem::offset_of!(TOKEN_GROUPS, Groups)
);

/// `MSV1_0_S4U_LOGON` followed by its strings. The logon takes one block, so the
/// strings must lie inside it.
struct LogonRequest {
    /// Whole units of eight bytes keep the structure aligned.
    block: Vec<u64>,
    size: u32,
}

impl LogonRequest {
    fn new(account: &str) -> Result<Self, Refusal> {
        let account = wide::terminated(account)?;
        let domain = wide::terminated(LOCAL_DOMAIN)?;
        let head = size_of::<MSV1_0_S4U_LOGON>();
        let size = head + size_of_val(account.as_slice()) + size_of_val(domain.as_slice());
        let mut block = vec![0_u64; size.div_ceil(size_of::<u64>())];
        let start = block.as_mut_ptr();
        // SAFETY: The block has room for the structure and both strings behind it,
        // and the structure at its start is aligned to eight bytes.
        #[allow(unsafe_code)]
        unsafe {
            let account_at = start.byte_add(head).cast::<u16>();
            let domain_at = account_at.add(account.len());
            account_at.copy_from_nonoverlapping(account.as_ptr(), account.len());
            domain_at.copy_from_nonoverlapping(domain.as_ptr(), domain.len());
            start.cast::<MSV1_0_S4U_LOGON>().write(MSV1_0_S4U_LOGON {
                MessageType: MsV1_0S4ULogon,
                Flags: 0,
                UserPrincipalName: unicode_string(account_at, account.len())?,
                DomainName: unicode_string(domain_at, domain.len())?,
            });
        }
        Ok(Self {
            block,
            size: u32::try_from(size).map_err(|_| failed(None))?,
        })
    }
}

/// Counted string over `units` units at `buffer`, the last one a NUL.
fn unicode_string(buffer: *mut u16, units: usize) -> Result<LSA_UNICODE_STRING, Refusal> {
    let maximum = u16::try_from(units * size_of::<u16>()).map_err(|_| failed(None))?;
    Ok(LSA_UNICODE_STRING {
        Length: maximum - 2,
        MaximumLength: maximum,
        Buffer: buffer,
    })
}

/// Counted string over ASCII `text`; the logon functions only read it.
fn ascii_string(text: &str) -> Result<LSA_STRING, Refusal> {
    let length = u16::try_from(text.len()).map_err(|_| failed(None))?;
    Ok(LSA_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: text.as_ptr().cast_mut(),
    })
}

fn unique_identifier() -> Result<LUID, Refusal> {
    let mut identifier = LUID::default();
    // SAFETY: `identifier` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { AllocateLocallyUniqueId(&raw mut identifier) };
    if done == 0 {
        return Err(last_error(Word::LogonFailed));
    }
    Ok(identifier)
}

/// Connection of a registered logon process; it ends on drop.
struct LogonProcess(HANDLE);

impl Drop for LogonProcess {
    fn drop(&mut self) {
        // SAFETY: This value is the only owner of the connection. A failure leaves
        // nothing to undo.
        #[allow(unsafe_code)]
        unsafe {
            LsaDeregisterLogonProcess(self.0);
        }
    }
}

impl LogonProcess {
    /// Needs `SeTcbPrivilege`, so only the service gets past it.
    fn register() -> Result<Self, Refusal> {
        let name = ascii_string(PROGRAM)?;
        let mut connection: HANDLE = std::ptr::null_mut();
        let mut mode = 0;
        // SAFETY: `name` describes a live string and both places receive one value.
        #[allow(unsafe_code)]
        let status =
            unsafe { LsaRegisterLogonProcess(&raw const name, &raw mut connection, &raw mut mode) };
        logon_status(status)?;
        Ok(Self(connection))
    }

    fn package(&self) -> Result<u32, Refusal> {
        let name = ascii_string(PACKAGE)?;
        let mut package = 0;
        // SAFETY: The connection is open, `name` describes a live string and
        // `package` receives one value.
        #[allow(unsafe_code)]
        let status =
            unsafe { LsaLookupAuthenticationPackage(self.0, &raw const name, &raw mut package) };
        logon_status(status)?;
        Ok(package)
    }

    fn log_on(
        &self,
        kind: SECURITY_LOGON_TYPE,
        package: u32,
        request: &LogonRequest,
        groups: Option<&GroupTable>,
        source: &TOKEN_SOURCE,
    ) -> Result<OwnedHandle, Refusal> {
        let origin = ascii_string(PROGRAM)?;
        let mut profile: *mut c_void = std::ptr::null_mut();
        let mut profile_size = 0;
        let mut session = LUID::default();
        let mut token: HANDLE = std::ptr::null_mut();
        let mut quotas = QUOTA_LIMITS::default();
        let mut reason = 0;
        // SAFETY: The connection is open. Request, group table with its SIDs,
        // source and origin outlive the call, the size describes the request, and
        // every other place receives one value of its type.
        #[allow(unsafe_code)]
        let status = unsafe {
            LsaLogonUser(
                self.0,
                &raw const origin,
                kind,
                package,
                request.block.as_ptr().cast(),
                request.size,
                groups.map_or(std::ptr::null(), |groups| std::ptr::from_ref(groups).cast()),
                source,
                &raw mut profile,
                &raw mut profile_size,
                &raw mut session,
                &raw mut token,
                &raw mut quotas,
                &raw mut reason,
            )
        };
        // SAFETY: The call returned null or a buffer that nothing else frees.
        #[allow(unsafe_code)]
        drop(unsafe { ReturnBuffer::adopt(profile) });
        // The second value is the exact reason where the system gives one.
        logon_status(if status != 0 && reason != 0 {
            reason
        } else {
            status
        })?;
        if token.is_null() {
            return Err(failed(None));
        }
        // SAFETY: On success the call hands over an open token without another
        // owner.
        #[allow(unsafe_code)]
        unsafe {
            adopt(token, Word::LogonFailed)
        }
    }
}

/// Buffer that the logon functions returned; it is freed on drop.
struct ReturnBuffer<T>(NonNull<T>);

impl<T> ReturnBuffer<T> {
    /// Take ownership of a returned buffer; null is `None`.
    ///
    /// # Safety
    /// `raw` is null or a buffer of the logon functions that nothing else frees.
    #[allow(unsafe_code)]
    unsafe fn adopt(raw: *mut T) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }
}

impl<T> Drop for ReturnBuffer<T> {
    fn drop(&mut self) {
        // SAFETY: This value is the only owner of the buffer.
        #[allow(unsafe_code)]
        unsafe {
            LsaFreeReturnBuffer(self.0.as_ptr().cast());
        }
    }
}

/// Returned data of one logon session.
struct SessionData(ReturnBuffer<SECURITY_LOGON_SESSION_DATA>);

impl SessionData {
    const fn get(&self) -> &SECURITY_LOGON_SESSION_DATA {
        // SAFETY: The buffer holds the structure that the system wrote, and it
        // lives as long as this value.
        #[allow(unsafe_code)]
        unsafe {
            self.0.0.as_ref()
        }
    }
}

/// Data of `session`, or the NTSTATUS value of the refusal.
fn session_data(session: LUID) -> Result<SessionData, u32> {
    let mut data = std::ptr::null_mut();
    // SAFETY: `session` is one identifier and `data` receives one pointer.
    #[allow(unsafe_code)]
    let status = unsafe { LsaGetLogonSessionData(&raw const session, &raw mut data) };
    // SAFETY: The call returned null or a buffer that nothing else frees.
    #[allow(unsafe_code)]
    let data = unsafe { ReturnBuffer::adopt(data) };
    match data {
        Some(data) if status == 0 => Ok(SessionData(data)),
        _ => Err(status.cast_unsigned()),
    }
}

/// Identifiers of all logon sessions of the host.
fn sessions() -> Result<Vec<LUID>, Refusal> {
    let mut count = 0;
    let mut list = std::ptr::null_mut();
    // SAFETY: Both places receive one value.
    #[allow(unsafe_code)]
    let status = unsafe { LsaEnumerateLogonSessions(&raw mut count, &raw mut list) };
    // SAFETY: The call returned null or a buffer that nothing else frees.
    #[allow(unsafe_code)]
    let list = unsafe { ReturnBuffer::adopt(list) };
    let Some(list) = list.filter(|_| status == 0) else {
        return Err(Refusal::with_os(Word::Internal, status.cast_unsigned()));
    };
    // SAFETY: On success the buffer holds `count` identifiers and is still owned.
    #[allow(unsafe_code)]
    let sessions = unsafe { std::slice::from_raw_parts(list.0.as_ptr(), count as usize) };
    Ok(sessions.to_vec())
}

#[cfg(test)]
mod tests {
    use super::{LogonRequest, logon_type};
    use crate::refusal::Word;
    use crate::windows::token::current_facts;
    use windows_sys::Win32::Security::Authentication::Identity::{
        LSA_UNICODE_STRING, MSV1_0_S4U_LOGON, MsV1_0S4ULogon,
    };

    /// ´test:unit:logon-request-is-one-block-with-its-strings´
    #[test]
    fn logon_request_is_one_block_with_its_strings() {
        let request = LogonRequest::new("example").expect("request");
        let start = request.block.as_ptr().addr();
        // SAFETY: The block starts with the initialized structure.
        #[allow(unsafe_code)]
        let head = unsafe { request.block.as_ptr().cast::<MSV1_0_S4U_LOGON>().read() };
        assert_eq!(head.MessageType, MsV1_0S4ULogon);
        assert_eq!(head.Flags, 0);
        let text = |string: LSA_UNICODE_STRING| {
            let end = string.Buffer.addr() + usize::from(string.MaximumLength);
            assert!(string.Buffer.addr() > start);
            assert!(end <= start + request.size as usize);
            // SAFETY: The checks above place the string inside the live block.
            #[allow(unsafe_code)]
            let units = unsafe {
                std::slice::from_raw_parts(string.Buffer, usize::from(string.Length) / 2)
            };
            String::from_utf16(units).expect("text")
        };
        assert_eq!(text(head.UserPrincipalName), "example");
        assert_eq!(text(head.DomainName), ".");
    }

    /// ´test:unit:unknown-logon-session-is-not-attested´
    #[test]
    fn unknown_logon_session_is_not_attested() {
        let refusal = logon_type(u64::MAX).expect_err("no session");
        assert_eq!(refusal.word, Word::CallerNotAttested);
        assert!(refusal.os.is_some());
        let session = current_facts().expect("facts").logon_session;
        assert!(logon_type(session).expect("own session") > 0);
    }
}
