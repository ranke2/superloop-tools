//! Principals and the strength of the identity that a process holds.
//!
//! A principal comes from the operating system or is derived from role names. It
//! is never read from a register: registers and reports carry roles and names.

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};

use windows_sys::Wdk::Storage::FileSystem::RtlCreateServiceSid;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, STATUS_OBJECT_NAME_INVALID, UNICODE_STRING,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    FreeSid, GetKernelObjectSecurity, GetLengthSid, GetTokenInformation,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY, TOKEN_USER, TokenAppContainerSid, TokenGroups, TokenUser,
    WinBuiltinAdministratorsSid, WinBuiltinAnyPackageSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY};
use windows_sys::Win32::System::Threading::OpenProcessToken;
use windows_sys::core::BOOL;

use super::SystemError;
use super::entry_mark::{ISSUED_FORM, MarkForm, form_of, is_loop_name, loop_mark};
use super::ffi::{Sid, check, own_handle, wide};
use super::process::own_process;

/// Name of the service that installs and owns the host's own files.
const INSTALLER_SERVICE: &str = "TrustedInstaller";

/// Longest `AppContainer` profile name that Windows accepts.
pub const PROFILE_NAME_MAX: usize = 64;

/// Why an identity could not be established or does not suffice.
///
/// Only `System` reports a failure of the host. Every other variant is a refusal whose
/// message starts with its name, and a command reports it with status 2.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// Loop, role and run names do not fit one profile name. Nothing is shortened.
    #[error("name-not-representable: the role name does not fit a container profile")]
    RoleName,
    /// The role's identity comes from a mechanism that this host lacks.
    #[error("host-unsupported: identity for role {0} requires the entry service")]
    RoleUnavailable(&'static str),
    #[error("identity-strength-insufficient: {command} accepts {accepted:?}, found {actual:?}")]
    StrengthInsufficient {
        command: String,
        accepted: Vec<Strength>,
        actual: Strength,
    },
    /// The process carries no active mark of the named loop, or a container confines it.
    #[error("identity-strength-insufficient: {command} requires an entry into loop {loop_name}")]
    EntryAbsent { command: String, loop_name: String },
    /// The token carries a mark that is switched off, only refuses, or has another
    /// form than the issued one. Such a process is neither entered nor the owner.
    #[error("identity-strength-insufficient: the entry that the process carries is not in force")]
    EntryNotInForce,
    #[error(transparent)]
    System(#[from] SystemError),
}

/// What separates the acting process from the owner's other programs.
///
/// The variants have no order: a container confines a worker, whereas an entry
/// adds access to a loop's private area. A command names each form it accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Strength {
    /// The owner's ordinary token. Nothing separates loops from each other.
    Owner,
    /// An `AppContainer` token. It reaches only what is granted to its profile
    /// and protects nothing from the owner's account.
    Container,
    /// A token with a loop's group marker, issued by the entry service.
    Entry,
}

/// Role whose principal is derived from names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role<'a> {
    /// A process that entered the loop.
    Loop,
    /// The identity that all workers of the loop share.
    Workers,
    /// One worker run of the loop.
    Run(&'a str),
}

/// One identity that an access entry can name or a token can carry.
///
/// Values compare by identity. There is no public text form because reports and
/// registers name roles instead.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Principal(Sid);

impl Principal {
    /// The user of the calling process, from its token.
    ///
    /// Elevated, restricted and container tokens of one account share this value;
    /// [`TokenIdentity::current`] tells them apart.
    ///
    /// # Errors
    /// `System` when the token cannot be read.
    pub fn current() -> Result<Self, IdentityError> {
        let operation = "identity::current";
        let token = current_token(operation)?;
        Ok(token_user(operation, token.as_handle())?)
    }

    /// The host's own `SYSTEM` identity.
    ///
    /// # Errors
    /// `System` when the host does not supply the identity.
    pub fn system() -> Result<Self, IdentityError> {
        Ok(Self(Sid::well_known(
            "identity::system",
            WinLocalSystemSid,
        )?))
    }

    /// The host's administrators group.
    ///
    /// # Errors
    /// `System` when the host does not supply the identity.
    pub fn administrators() -> Result<Self, IdentityError> {
        Ok(Self(Sid::well_known(
            "identity::administrators",
            WinBuiltinAdministratorsSid,
        )?))
    }

    /// The identity of the host's installation service, which owns the host's own
    /// files. It is computed from the service's fixed name, not taken from the owner
    /// of a folder that the environment names.
    ///
    /// Measured on Windows 11 build 26300: the system drive's root, the Windows folder,
    /// `Program Files` and a system file belong to this identity.
    ///
    /// # Errors
    /// `System` when the host does not supply the identity.
    pub fn installer() -> Result<Self, IdentityError> {
        Ok(Self(service_sid("identity::installer", INSTALLER_SERVICE)?))
    }

    /// The group of every container, whatever its profile. An entry for it admits all
    /// of them. It names no single worker.
    ///
    /// # Errors
    /// `System` when the host does not supply the identity.
    pub fn all_containers() -> Result<Self, IdentityError> {
        Ok(Self(Sid::well_known(
            "identity::all_containers",
            WinBuiltinAnyPackageSid,
        )?))
    }

    /// Derive the principal of a role. The same names give the same principal,
    /// and the derivation creates nothing.
    ///
    /// `Workers` and `Run` derive the container identity of [`profile_name`].
    ///
    /// `Loop` derives the mark that an entry into the loop gives to the calling
    /// account, in the form that [`ISSUED_FORM`] registers. The value says that the mark
    /// can be named, not that an entry service is set up on this host or answers; a caller
    /// that depends on the service asks it. The loop's name follows the rule of that service, which
    /// allows 64 characters and refuses device names.
    ///
    /// # Errors
    /// `RoleName`; `RoleUnavailable` for `Loop` when no form of the mark is registered;
    /// `System`.
    pub fn for_role(loop_name: &str, role: Role<'_>) -> Result<Self, IdentityError> {
        let operation = "identity::for_role";
        if role == Role::Loop {
            let mark = mark_text(operation, ISSUED_FORM, &Self::current()?, loop_name)?;
            return Ok(Self(Sid::from_text(operation, &mark)?));
        }
        let name = profile_name(loop_name, role)?;
        Ok(Self(container_sid(operation, &name)?))
    }

    /// The owner recorded on an open object. The handle needs the right to read
    /// the access rule, which every [`super::dir::Access`] includes.
    ///
    /// # Errors
    /// `System` when the owner cannot be read.
    pub fn owner_of(object: BorrowedHandle<'_>) -> Result<Self, IdentityError> {
        let operation = "identity::owner_of";
        let descriptor = read_descriptor(operation, object, OWNER_SECURITY_INFORMATION)?;
        Ok(owner_in(operation, &descriptor)?)
    }

    /// Wrap a SID for the other leaves.
    pub(super) const fn from_sid(sid: Sid) -> Self {
        Self(sid)
    }

    /// The SID for system calls and SDDL text.
    pub(super) const fn sid(&self) -> &Sid {
        &self.0
    }
}

/// The identities that one token carries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenIdentity {
    pub user: Principal,
    /// The container identity, absent for an ordinary token.
    pub container: Option<Principal>,
    /// Enabled groups, including a loop's marker. Deny-only groups are left out.
    pub groups: Vec<Principal>,
}

impl TokenIdentity {
    /// Read the calling process's token.
    ///
    /// # Errors
    /// `System` when the token cannot be read.
    pub fn current() -> Result<Self, IdentityError> {
        Self::of_token(current_token("identity::token_current")?.as_handle())
    }

    /// Read an open token that grants the query right. The channel leaf passes
    /// the token of an impersonated client.
    ///
    /// # Errors
    /// `System` when any part of the token cannot be read.
    pub(super) fn of_token(token: BorrowedHandle<'_>) -> Result<Self, IdentityError> {
        let operation = "identity::of_token";
        Ok(Self {
            user: token_user(operation, token)?,
            container: token_container(operation, token)?,
            groups: active_groups(token_groups(operation, token)?),
        })
    }
}

/// One group of a token with the switches that the host reports for it.
pub(super) struct TokenGroup {
    pub(super) principal: Principal,
    pub(super) attributes: u32,
}

/// The marks of the entry service's branch in one token, in every state.
///
/// Equal values carry the same marks with the same switches; the order in the token
/// does not count.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct EntryMarks(Vec<EntryMark>);

#[derive(Clone, Eq, PartialEq)]
struct EntryMark {
    sid: String,
    form: MarkForm,
    attributes: u32,
}

impl EntryMarks {
    /// Pick the marks out of a complete list of groups.
    pub(super) fn among(
        operation: &'static str,
        groups: &[TokenGroup],
    ) -> Result<Self, SystemError> {
        let mut marks = Vec::new();
        for group in groups {
            let sid = group.principal.sid().to_text(operation)?;
            if let Some(form) = form_of(&sid) {
                marks.push(EntryMark {
                    sid,
                    form,
                    attributes: group.attributes,
                });
            }
        }
        marks.sort_by(|left, right| {
            (&left.sid, left.attributes).cmp(&(&right.sid, right.attributes))
        });
        Ok(Self(marks))
    }

    /// Whether the token carries no mark at all, not even one that is switched off.
    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for EntryMarks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "EntryMarks({})", self.0.len())
    }
}

/// Read the marks of an open token that grants the query right.
///
/// Measured on Windows 11 build 26300: a group that only refuses in a restricted copy
/// appears as such in the token of a connection that the copy opened at the identification
/// level. Whether groups that are switched off appear there is unmeasured.
///
/// # Errors
/// `System` when the groups cannot be read. An unreadable token never counts as one
/// without marks.
pub(super) fn entry_marks(token: BorrowedHandle<'_>) -> Result<EntryMarks, IdentityError> {
    let operation = "identity::entry_marks";
    Ok(EntryMarks::among(
        operation,
        &token_groups(operation, token)?,
    )?)
}

/// The registered form, or the refusal of every operation that depends on one.
/// Callers outside of tests pass [`ISSUED_FORM`].
pub(super) fn issued(form: Option<MarkForm>) -> Result<MarkForm, IdentityError> {
    form.ok_or(IdentityError::RoleUnavailable("loop"))
}

/// The text of the loop's mark for one owner.
fn mark_text(
    operation: &'static str,
    form: Option<MarkForm>,
    owner: &Principal,
    loop_name: &str,
) -> Result<String, IdentityError> {
    if !is_loop_name(loop_name) {
        return Err(IdentityError::RoleName);
    }
    let form = issued(form)?;
    let owner = owner.sid().to_text(operation)?;
    loop_mark(form, &owner, loop_name).ok_or(IdentityError::RoleName)
}

/// The calling account, `SYSTEM` and the administrators group.
///
/// The host's installer is not among them. A caller that checks files of the host adds
/// [`Principal::installer`] where a reader can see it.
///
/// # Errors
/// `System` when the token cannot be read or the host does not supply an identity.
pub fn owner_and_host() -> Result<[Principal; 3], IdentityError> {
    Ok([
        Principal::current()?,
        Principal::system()?,
        Principal::administrators()?,
    ])
}

/// The container profile name of a loop's `Workers` or `Run` role.
///
/// Pure. The name uses only the characters that profiles accept, keeps distinct
/// inputs distinct, and has at most [`PROFILE_NAME_MAX`] characters. The fixed
/// parts leave 49 characters for the loop and run names together.
///
/// A loop name holds lower-case letters, digits and hyphens, so the first dot
/// after it ends it. A run name may also hold underscores and inner dots. Upper
/// case is refused in both, because the profile's folder name ignores case and two
/// runs would share it; a final dot is refused because the folder name loses it.
///
/// # Errors
/// `RoleName` for a name that does not fit or would be ambiguous;
/// `RoleUnavailable` for `Loop`, which has no profile.
pub fn profile_name(loop_name: &str, role: Role<'_>) -> Result<String, IdentityError> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let starts_plain = |name: &str| name.bytes().next().is_some_and(plain);
    if !starts_plain(loop_name) || !loop_name.bytes().all(|byte| plain(byte) || byte == b'-') {
        return Err(IdentityError::RoleName);
    }
    let name = match role {
        Role::Loop => return Err(IdentityError::RoleUnavailable("loop")),
        Role::Workers => format!("superloop.{loop_name}.workers"),
        Role::Run(run) => {
            if !starts_plain(run)
                || run.ends_with('.')
                || !run
                    .bytes()
                    .all(|byte| plain(byte) || b"-_.".contains(&byte))
            {
                return Err(IdentityError::RoleName);
            }
            format!("superloop.{loop_name}.run.{run}")
        }
    };
    if name.len() > PROFILE_NAME_MAX {
        return Err(IdentityError::RoleName);
    }
    Ok(name)
}

/// The form of separation that holds for the calling process.
///
/// All groups of the token are read with their switches. `Entry` requires that every
/// mark in the token is active and has the issued form; it does not say which loop was
/// entered, which [`require_entry`] answers. A token with any mark is never `Owner`.
/// A restricted token without a container and without a mark reports `Owner`, the form
/// that claims no separation.
///
/// Measured on Windows 11 build 26300: the token of an entered process carries the mark as
/// an active group. So does a process that the host's management service started for an
/// entered program, and it lies outside the innermost job of that program. `Entry`
/// therefore says nothing about the unit that ends the process.
///
/// To measure: the answer of this function inside an entry, and how a mark appears in a
/// restricted copy of an entered token. A copy can keep the mark active and still fail at
/// the access entries that name it.
///
/// # Errors
/// `RoleUnavailable` for a token with a mark when no form is registered;
/// `EntryNotInForce` for a mark that is switched off, only refuses or has another form;
/// `System` when the token cannot be read. An unreadable token is never `Owner`.
pub fn strength() -> Result<Strength, IdentityError> {
    let token = current_token("identity::strength")?;
    let confined = token_container("identity::strength", token.as_handle())?.is_some();
    strength_of(confined, &entry_marks(token.as_handle())?, ISSUED_FORM)
}

/// Refuse a command unless the process holds one of the accepted forms.
///
/// # Errors
/// `StrengthInsufficient` with the command, or the errors of [`strength`].
pub fn require_strength(command: &str, accepted: &[Strength]) -> Result<Strength, IdentityError> {
    let actual = strength()?;
    if accepted.contains(&actual) {
        return Ok(actual);
    }
    Err(IdentityError::StrengthInsufficient {
        command: command.to_owned(),
        accepted: accepted.to_vec(),
        actual,
    })
}

/// Refuse a command unless the process entered exactly this loop.
///
/// The process's own token must carry the active mark of the loop for its account, and
/// no container may confine it. Marks of other loops do not count.
///
/// # Errors
/// `RoleName` for a name outside the rule of the entry service; `RoleUnavailable`
/// when no form of the mark is registered; `EntryAbsent` with the command and the loop;
/// `System` when the token cannot be read.
pub fn require_entry(command: &str, loop_name: &str) -> Result<(), IdentityError> {
    let operation = "identity::require_entry";
    let token = current_token(operation)?;
    let owner = token_user(operation, token.as_handle())?;
    let mark = mark_text(operation, ISSUED_FORM, &owner, loop_name)?;
    let confined = token_container(operation, token.as_handle())?.is_some();
    if has_entry(confined, &entry_marks(token.as_handle())?, &mark) {
        return Ok(());
    }
    Err(IdentityError::EntryAbsent {
        command: command.to_owned(),
        loop_name: loop_name.to_owned(),
    })
}

fn has_entry(confined: bool, marks: &EntryMarks, mark: &str) -> bool {
    !confined
        && marks
            .0
            .iter()
            .any(|carried| carried.sid == mark && grants_access(carried.attributes))
}

fn strength_of(
    confined: bool,
    marks: &EntryMarks,
    form: Option<MarkForm>,
) -> Result<Strength, IdentityError> {
    if confined {
        return Ok(Strength::Container);
    }
    if marks.is_empty() {
        return Ok(Strength::Owner);
    }
    let form = issued(form)?;
    if marks
        .0
        .iter()
        .all(|mark| mark.form == form && grants_access(mark.attributes))
    {
        Ok(Strength::Entry)
    } else {
        Err(IdentityError::EntryNotInForce)
    }
}

/// The error for host data that does not have its documented layout.
pub(super) fn malformed(operation: &'static str) -> SystemError {
    SystemError::new(
        operation,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the security data does not have its documented layout",
        ),
    )
}

/// Repeat a query with the size that the host asks for until the answer fits.
///
/// `query` receives a buffer, its size in bytes, and the location for the needed
/// size. The buffer has the alignment of `Word`.
fn sized_query<Word: Clone + Default>(
    operation: &'static str,
    mut query: impl FnMut(*mut c_void, u32, *mut u32) -> BOOL,
) -> Result<Vec<Word>, SystemError> {
    let mut bytes = 256_u32;
    loop {
        let mut buffer = vec![Word::default(); (bytes as usize).div_ceil(size_of::<Word>())];
        let mut needed = 0;
        let Err(error) = check(
            operation,
            query(buffer.as_mut_ptr().cast(), bytes, &raw mut needed),
        ) else {
            return Ok(buffer);
        };
        if error.code() != Some(ERROR_INSUFFICIENT_BUFFER) || needed <= bytes {
            return Err(error);
        }
        bytes = needed;
    }
}

/// Read the named parts of an object's security descriptor in self-relative form.
///
/// The words start with the 20-byte header, whose offsets count from its start.
/// The handle needs `READ_CONTROL`.
#[allow(unsafe_code)]
pub(super) fn read_descriptor(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    parts: OBJECT_SECURITY_INFORMATION,
) -> Result<Vec<u32>, SystemError> {
    sized_query(operation, |buffer, bytes, needed| {
        // SAFETY: the handle is open while borrowed, the buffer is writable for
        // `bytes` bytes and aligned to four, and `needed` is a writable location.
        unsafe { GetKernelObjectSecurity(object.as_raw_handle(), parts, buffer, bytes, needed) }
    })
}

/// The owner in the words that [`read_descriptor`] returned.
pub(super) fn owner_in(
    operation: &'static str,
    descriptor: &[u32],
) -> Result<Principal, SystemError> {
    let sid = descriptor
        .get(1)
        .filter(|offset| **offset != 0)
        .and_then(|offset| words_at(descriptor, *offset))
        .ok_or_else(|| malformed(operation))?;
    Ok(Principal::from_sid(sid_in(operation, sid)?))
}

/// The words from a byte offset onwards, if the offset is aligned and inside.
pub(super) fn words_at(words: &[u32], offset: u32) -> Option<&[u32]> {
    offset
        .is_multiple_of(4)
        .then(|| words.get(offset as usize / 4..))
        .flatten()
}

/// Copy the SID that starts at the first word. Later words are ignored.
#[allow(unsafe_code)]
pub(super) fn sid_in(operation: &'static str, words: &[u32]) -> Result<Sid, SystemError> {
    let complete = words
        .first()
        .map(|first| 2 + usize::from(first.to_le_bytes()[1]))
        .and_then(|length| words.get(..length))
        .ok_or_else(|| malformed(operation))?;
    // SAFETY: the slice holds the eight-byte header and as many sub-authorities
    // as the header counts, which is the complete extent of a SID.
    unsafe { Sid::copy(operation, complete.as_ptr().cast_mut().cast()) }
}

/// The words of a SID, for building a binary access entry.
#[allow(unsafe_code)]
pub(super) fn sid_words(sid: &Sid) -> Vec<u32> {
    // SAFETY: the value holds a valid SID.
    let bytes = unsafe { GetLengthSid(sid.as_psid()) };
    // SAFETY: a SID is `bytes` long, which is a multiple of four, aligned to four,
    // and alive while `sid` is borrowed.
    unsafe { std::slice::from_raw_parts(sid.as_psid().cast::<u32>(), bytes as usize / 4) }.to_vec()
}

fn current_token(operation: &'static str) -> Result<OwnedHandle, SystemError> {
    process_token(operation, own_process())
}

/// Open the token of a process for reading. The handle needs the limited query
/// right.
#[allow(unsafe_code)]
pub(super) fn process_token(
    operation: &'static str,
    process: BorrowedHandle<'_>,
) -> Result<OwnedHandle, SystemError> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the borrow keeps the handle open, and the output is writable.
    check(operation, unsafe {
        OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &raw mut token)
    })?;
    // SAFETY: the successful call opened the token for this caller alone.
    unsafe { own_handle(operation, token) }
}

/// Read one variable-size part of a token, aligned for its pointer fields.
#[allow(unsafe_code)]
fn token_information(
    operation: &'static str,
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<Vec<u64>, SystemError> {
    sized_query(operation, |buffer, bytes, needed| {
        // SAFETY: the handle is open while borrowed, the buffer is writable for
        // `bytes` bytes and aligned to eight, and `needed` is a writable location.
        unsafe { GetTokenInformation(token.as_raw_handle(), class, buffer, bytes, needed) }
    })
}

#[allow(unsafe_code)]
fn token_user(
    operation: &'static str,
    token: BorrowedHandle<'_>,
) -> Result<Principal, SystemError> {
    let buffer = token_information(operation, token, TokenUser)?;
    // SAFETY: the class fills the aligned buffer with a `TOKEN_USER`.
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() };
    // SAFETY: the pointer refers to a SID inside `buffer`, which is still alive.
    Ok(Principal(unsafe { Sid::copy(operation, user.User.Sid) }?))
}

#[allow(unsafe_code)]
fn token_container(
    operation: &'static str,
    token: BorrowedHandle<'_>,
) -> Result<Option<Principal>, SystemError> {
    let buffer = token_information(operation, token, TokenAppContainerSid)?;
    // SAFETY: the class fills the aligned buffer with this structure.
    let container = unsafe {
        buffer
            .as_ptr()
            .cast::<TOKEN_APPCONTAINER_INFORMATION>()
            .read()
    }
    .TokenAppContainer;
    if container.is_null() {
        return Ok(None);
    }
    // SAFETY: the pointer refers to a SID inside `buffer`, which is still alive.
    Ok(Some(Principal(unsafe { Sid::copy(operation, container) }?)))
}

/// Read every group of a token, also those that grant nothing.
#[allow(unsafe_code)]
pub(super) fn token_groups(
    operation: &'static str,
    token: BorrowedHandle<'_>,
) -> Result<Vec<TokenGroup>, SystemError> {
    let buffer = token_information(operation, token, TokenGroups)?;
    let list = buffer.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: the class fills the aligned buffer with a count and that many
    // elements, and the slice does not outlive `buffer`.
    let groups = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*list).Groups).cast::<SID_AND_ATTRIBUTES>(),
            (*list).GroupCount as usize,
        )
    };
    groups
        .iter()
        .map(|group| {
            Ok(TokenGroup {
                // SAFETY: the pointer refers to a SID inside `buffer`, which is alive.
                principal: Principal(unsafe { Sid::copy(operation, group.Sid) }?),
                attributes: group.Attributes,
            })
        })
        .collect()
}

/// The groups that take part in allowing entries.
fn active_groups(groups: Vec<TokenGroup>) -> Vec<Principal> {
    groups
        .into_iter()
        .filter(|group| grants_access(group.attributes))
        .map(|group| group.principal)
        .collect()
}

/// Whether a group with these attributes takes part in allowing entries.
const fn grants_access(attributes: u32) -> bool {
    attributes & SE_GROUP_ENABLED.cast_unsigned() != 0
        && attributes & SE_GROUP_USE_FOR_DENY_ONLY.cast_unsigned() == 0
}

/// Compute the identity of a service from its name. The host looks up no account, and
/// the service need not exist.
#[allow(unsafe_code)]
fn service_sid(operation: &'static str, service: &str) -> Result<Sid, SystemError> {
    let mut units = service.encode_utf16().collect::<Vec<_>>();
    let length = u16::try_from(size_of_val(units.as_slice()))
        .map_err(|_| SystemError::from_ntstatus(operation, STATUS_OBJECT_NAME_INVALID))?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let mut words = [0_u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
    let mut bytes = SECURITY_MAX_SID_SIZE;
    // SAFETY: the name refers to `units`, which outlives the call, and the aligned
    // buffer has the maximum SID size, which `bytes` names.
    let status =
        unsafe { RtlCreateServiceSid(&raw const name, words.as_mut_ptr().cast(), &raw mut bytes) };
    if status < 0 {
        return Err(SystemError::from_ntstatus(operation, status));
    }
    // SAFETY: the successful call wrote a complete SID into the buffer.
    unsafe { Sid::copy(operation, words.as_mut_ptr().cast()) }
}

/// Compute the container identity of a profile name. The profile need not exist and
/// is not created.
#[allow(unsafe_code)]
pub(super) fn container_sid(operation: &'static str, profile: &str) -> Result<Sid, SystemError> {
    let profile = wide(operation, profile)?;
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: the name is terminated and the output location is writable.
    let result =
        unsafe { DeriveAppContainerSidFromAppContainerName(profile.as_ptr(), &raw mut sid) };
    if result < 0 {
        return Err(SystemError::from_hresult(operation, result));
    }
    // SAFETY: the successful call allocated the SID for this caller.
    unsafe { take_container_sid(operation, sid) }
}

/// Copy a container SID and release the system's allocation.
///
/// # Safety
/// `sid` is a complete SID from a profile call, and no other value owns it.
#[allow(unsafe_code)]
pub(super) unsafe fn take_container_sid(
    operation: &'static str,
    sid: PSID,
) -> Result<Sid, SystemError> {
    // SAFETY: the SID is complete and readable by contract.
    let copied = unsafe { Sid::copy(operation, sid) };
    // SAFETY: the caller hands over the SID, `FreeSid` is its documented release,
    // and the pointer is not used again.
    unsafe { FreeSid(sid) };
    copied
}

#[cfg(test)]
mod tests {
    use super::{
        EntryMarks, INSTALLER_SERVICE, ISSUED_FORM, IdentityError, MarkForm, PROFILE_NAME_MAX,
        Principal, Role, Sid, Strength, TokenGroup, TokenIdentity, active_groups, current_token,
        entry_marks, grants_access, has_entry, issued, mark_text, owner_and_host, profile_name,
        require_entry, require_strength, service_sid, sid_in, strength, strength_of, words_at,
    };
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    /// Switches of a group that is mandatory, on by default and on.
    const ON: u32 = 0x7;
    const OFF: u32 = 0;
    const DENY_ONLY: u32 = 0x10;
    const FORMS: [MarkForm; 3] = [MarkForm::K1, MarkForm::K2, MarkForm::K3];

    fn mark_of(form: MarkForm, loop_name: &str) -> String {
        let owner = Principal::system().expect("owner");
        mark_text("probe", Some(form), &owner, loop_name).expect("mark")
    }

    fn group(sid: &str, attributes: u32) -> TokenGroup {
        TokenGroup {
            principal: Principal(Sid::from_text("probe", sid).expect("group")),
            attributes,
        }
    }

    fn marks(groups: &[(&str, u32)]) -> EntryMarks {
        let groups = groups
            .iter()
            .map(|(sid, attributes)| group(sid, *attributes))
            .collect::<Vec<_>>();
        EntryMarks::among("probe", &groups).expect("marks")
    }

    /// Open an object of the host with the right to read its rule and nothing else.
    fn rule_handle(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL};
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .expect("object of the host")
    }

    /// ´test:unit:installer-identity-comes-from-the-service-name´
    #[test]
    fn installer_identity_comes_from_the_service_name() {
        let installer = Principal::installer().expect("installer");
        let text = installer.sid().to_text("probe").expect("text form");
        assert_eq!(
            text,
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
        let derive = |name: &str| service_sid("probe", name).expect("service identity");
        assert_eq!(derive(&INSTALLER_SERVICE.to_lowercase()), *installer.sid());
        assert_ne!(derive("TrustedInstaller2"), *installer.sid());
        assert!(service_sid("probe", &"a".repeat(0x8000)).is_err());
    }

    /// The measurement that the contract of `Principal::installer` names. It only reads.
    /// ´test:unit:host-files-belong-to-the-installer´
    #[test]
    fn host_files_belong_to_the_installer() {
        let installer = Principal::installer().expect("installer");
        let folder = |name: &str| PathBuf::from(std::env::var_os(name).expect("host folder"));
        let windows = folder("SystemRoot");
        let root = windows.ancestors().last().expect("drive root").to_owned();
        let library = windows.join("System32").join("kernel32.dll");
        for path in [root, windows, folder("ProgramFiles"), library] {
            let owner = Principal::owner_of(rule_handle(&path).as_handle()).expect("owner");
            assert!(owner == installer, "{}", path.display());
        }
        // An object of this process shows that the comparison can fail.
        let own = tempfile::tempfile().expect("file");
        assert_ne!(
            Principal::owner_of(own.as_handle()).expect("owner"),
            installer
        );
    }

    /// ´test:unit:host-principals-leave-out-installer-and-containers´
    #[test]
    fn host_principals_leave_out_installer_and_containers() {
        let containers = Principal::all_containers().expect("containers");
        assert_eq!(
            containers.sid().to_text("probe").expect("text form"),
            "S-1-15-2-1"
        );
        let trusted = owner_and_host().expect("trusted principals");
        assert_eq!(
            trusted,
            [
                Principal::current().expect("current"),
                Principal::system().expect("system"),
                Principal::administrators().expect("administrators"),
            ]
        );
        assert!(!trusted.contains(&containers));
        assert!(!trusted.contains(&Principal::installer().expect("installer")));
    }

    /// ´test:unit:every-mark-keeps-a-token-from-passing-as-the-owner´
    #[test]
    fn every_mark_keeps_a_token_from_passing_as_the_owner() {
        let none = marks(&[("S-1-5-32-545", ON), ("S-1-5-32-544", DENY_ONLY)]);
        assert!(none.is_empty());
        for form in FORMS {
            let mark = mark_of(form, "alpha");
            let entered = marks(&[("S-1-5-32-545", ON), (&mark, ON)]);
            for registered in [None, Some(form)] {
                assert!(matches!(
                    strength_of(true, &entered, registered),
                    Ok(Strength::Container)
                ));
                assert!(matches!(
                    strength_of(false, &none, registered),
                    Ok(Strength::Owner)
                ));
            }
            assert!(matches!(
                strength_of(false, &entered, Some(form)),
                Ok(Strength::Entry)
            ));
            for attributes in [ON, OFF, DENY_ONLY, ON | DENY_ONLY] {
                assert!(matches!(
                    strength_of(false, &marks(&[(&mark, attributes)]), None),
                    Err(IdentityError::RoleUnavailable("loop"))
                ));
            }
            for attributes in [OFF, DENY_ONLY, ON | DENY_ONLY] {
                assert!(matches!(
                    strength_of(false, &marks(&[(&mark, attributes)]), Some(form)),
                    Err(IdentityError::EntryNotInForce)
                ));
            }
            for other in FORMS.into_iter().filter(|other| *other != form) {
                assert!(matches!(
                    strength_of(false, &entered, Some(other)),
                    Err(IdentityError::EntryNotInForce)
                ));
            }
            // An active mark does not cover for one that is switched off.
            let mixed = marks(&[(&mark, ON), (&mark_of(form, "beta"), OFF)]);
            assert!(matches!(
                strength_of(false, &mixed, Some(form)),
                Err(IdentityError::EntryNotInForce)
            ));
        }
    }

    /// Why the marks are read with their switches: the active groups alone show nothing
    /// of a mark that is switched off, so the token would look like the owner's.
    /// ´test:unit:switched-off-marks-are-missing-from-the-active-groups´
    #[test]
    fn switched_off_marks_are_missing_from_the_active_groups() {
        let mark = mark_of(MarkForm::K1, "alpha");
        for attributes in [OFF, DENY_ONLY] {
            let groups = vec![group("S-1-5-32-545", ON), group(&mark, attributes)];
            let all = EntryMarks::among("probe", &groups).expect("marks");
            assert!(!all.is_empty());
            let active = active_groups(groups);
            assert_eq!(active, [group("S-1-5-32-545", ON).principal]);
            let visible = active
                .into_iter()
                .map(|principal| TokenGroup {
                    principal,
                    attributes: ON,
                })
                .collect::<Vec<_>>();
            let visible = EntryMarks::among("probe", &visible).expect("marks");
            assert!(matches!(
                strength_of(false, &visible, Some(MarkForm::K1)),
                Ok(Strength::Owner)
            ));
            assert!(strength_of(false, &all, Some(MarkForm::K1)).is_err());
        }
    }

    /// ´test:unit:entry-marks-compare-switches-and-show-only-their-number´
    #[test]
    fn entry_marks_compare_switches_and_show_only_their_number() {
        let alpha = mark_of(MarkForm::K1, "alpha");
        let beta = mark_of(MarkForm::K1, "beta");
        let both = marks(&[(&alpha, ON), (&beta, ON)]);
        assert_eq!(
            both,
            marks(&[(&beta, ON), ("S-1-5-32-545", ON), (&alpha, ON)])
        );
        assert_ne!(both, marks(&[(&alpha, ON), (&beta, OFF)]));
        assert_ne!(both, marks(&[(&alpha, ON)]));
        assert_ne!(marks(&[(&alpha, ON)]), marks(&[(&beta, ON)]));
        assert_eq!(format!("{both:?}"), "EntryMarks(2)");
    }

    /// ´test:unit:entry-requires-the-active-mark-of-the-same-loop´
    #[test]
    fn entry_requires_the_active_mark_of_the_same_loop() {
        for form in FORMS {
            let alpha = mark_of(form, "alpha");
            let beta = mark_of(form, "beta");
            assert!(has_entry(
                false,
                &marks(&[(&beta, OFF), (&alpha, ON)]),
                &alpha
            ));
            assert!(!has_entry(true, &marks(&[(&alpha, ON)]), &alpha));
            assert!(!has_entry(false, &marks(&[(&beta, ON)]), &alpha));
            assert!(!has_entry(false, &marks(&[(&alpha, OFF)]), &alpha));
            assert!(!has_entry(false, &marks(&[(&alpha, DENY_ONLY)]), &alpha));
            assert!(!has_entry(false, &marks(&[]), &alpha));
        }
    }

    /// ´test:unit:loop-marks-belong-to-one-account-and-one-loop´
    #[test]
    fn loop_marks_belong_to_one_account_and_one_loop() {
        let owner = Principal::system().expect("system");
        let other = Principal::administrators().expect("administrators");
        let text = |owner, name| mark_text("probe", Some(MarkForm::K1), owner, name).expect("mark");
        assert_eq!(text(&owner, "alpha"), text(&owner, "alpha"));
        assert_ne!(text(&owner, "alpha"), text(&other, "alpha"));
        assert_ne!(text(&owner, "alpha"), text(&owner, "beta"));
        // A bad name is refused with and without a registered form.
        for form in [None, Some(MarkForm::K1)] {
            for name in ["", "Alpha", "-alpha", "alpha.run", "con", &"a".repeat(65)] {
                assert!(
                    matches!(
                        mark_text("probe", form, &owner, name),
                        Err(IdentityError::RoleName)
                    ),
                    "{name:?}"
                );
            }
        }
        assert!(matches!(
            Principal::for_role("con", Role::Loop),
            Err(IdentityError::RoleName)
        ));
        assert!(matches!(
            require_entry("probe", "con"),
            Err(IdentityError::RoleName)
        ));
    }

    /// The test program runs without an entry, whether or not a form is registered.
    /// ´test:unit:process-without-an-entry-is-refused-by-name´
    #[test]
    fn process_without_an_entry_is_refused_by_name() {
        let token = current_token("probe").expect("token");
        assert!(entry_marks(token.as_handle()).expect("marks").is_empty());
        assert!(matches!(
            strength(),
            Ok(Strength::Owner | Strength::Container)
        ));
        let error = require_entry("probe", "alpha").expect_err("no entry");
        let expected = if ISSUED_FORM.is_some() {
            "identity-strength-insufficient: probe requires an entry into loop alpha"
        } else {
            "host-unsupported: identity for role loop requires the entry service"
        };
        assert_eq!(error.to_string(), expected);
        assert!(
            IdentityError::EntryNotInForce
                .to_string()
                .starts_with("identity-strength-insufficient: ")
        );
    }

    /// ´test:unit:process-token-agrees-with-the-current-principal´
    #[test]
    fn process_token_agrees_with_the_current_principal() {
        let current = Principal::current().expect("current principal");
        let token = TokenIdentity::current().expect("current token");
        assert_eq!(token.user, current);
        assert_ne!(token.groups, []);
        assert!(!token.groups.contains(&current));
    }

    /// ´test:unit:deny-only-groups-grant-no-access´
    #[test]
    fn deny_only_groups_grant_no_access() {
        assert!(grants_access(0x7));
        assert!(!grants_access(0x10));
        assert!(!grants_access(0x14));
        assert!(!grants_access(0));
    }

    /// ´test:unit:object-owner-comes-from-the-held-object´
    #[test]
    fn object_owner_comes_from_the_held_object() {
        let file = tempfile::tempfile().expect("file");
        let owner = Principal::owner_of(file.as_handle()).expect("owner");
        // An elevated token can leave new objects to the administrators group.
        assert!(
            owner == Principal::current().expect("current")
                || owner == Principal::administrators().expect("administrators")
        );
        // A handle without the right to read the rule yields no owner.
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("blind");
        std::fs::write(&path, b"").expect("file");
        let blind = std::os::windows::fs::OpenOptionsExt::access_mode(
            &mut std::fs::OpenOptions::new(),
            windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES,
        )
        .open(&path)
        .expect("attribute handle");
        assert!(matches!(
            Principal::owner_of(blind.as_handle()),
            Err(IdentityError::System(_))
        ));
    }

    /// ´test:unit:container-roles-derive-stable-distinct-principals´
    #[test]
    fn container_roles_derive_stable_distinct_principals() {
        let derive = |name, role| Principal::for_role(name, role).expect("principal");
        let workers = derive("alpha", Role::Workers);
        assert_eq!(workers, derive("alpha", Role::Workers));
        assert_ne!(workers, derive("beta", Role::Workers));
        assert_ne!(workers, derive("alpha", Role::Run("workers")));
        assert_ne!(
            derive("alpha", Role::Run("one")),
            derive("alpha", Role::Run("two"))
        );
        let text = workers.sid().to_text("probe").expect("text form");
        assert!(text.starts_with("S-1-15-2-"), "{text}");
    }

    /// ´test:unit:loop-role-is-refused-without-the-entry-service´
    #[test]
    fn loop_role_is_refused_without_the_entry_service() {
        let owner = Principal::current().expect("current");
        for error in [
            mark_text("probe", None, &owner, "alpha").expect_err("no form"),
            issued(None).expect_err("no form"),
        ] {
            assert_eq!(
                error.to_string(),
                "host-unsupported: identity for role loop requires the entry service"
            );
        }
        match Principal::for_role("alpha", Role::Loop) {
            Ok(mark) => {
                let expected = mark_text("probe", ISSUED_FORM, &owner, "alpha").expect("mark");
                assert_eq!(mark.sid().to_text("probe").expect("text form"), expected);
            }
            Err(IdentityError::RoleUnavailable("loop")) => assert!(ISSUED_FORM.is_none()),
            Err(error) => panic!("unexpected refusal: {error}"),
        }
    }

    /// ´test:unit:profile-names-refuse-loss-and-ambiguity´
    #[test]
    fn profile_names_refuse_loss_and_ambiguity() {
        assert_eq!(
            profile_name("alpha", Role::Run("r1.a_b")).expect("name"),
            "superloop.alpha.run.r1.a_b"
        );
        for (loop_name, run) in [
            ("", "one"),
            ("Alpha", "one"),
            ("alpha.run", "one"),
            ("-alpha", "one"),
            ("alpha", ""),
            ("alpha", "One"),
            ("alpha", "one."),
            ("alpha", ".one"),
            ("alpha", "one two"),
            ("alpha", "\u{e9}"),
        ] {
            assert!(
                matches!(
                    profile_name(loop_name, Role::Run(run)),
                    Err(IdentityError::RoleName)
                ),
                "{loop_name:?} {run:?}"
            );
        }
        let longest = "r".repeat(PROFILE_NAME_MAX - "superloop.a.run.".len());
        let name = profile_name("a", Role::Run(&longest)).expect("longest name");
        assert_eq!(name.len(), PROFILE_NAME_MAX);
        assert!(profile_name("a", Role::Run(&format!("{longest}r"))).is_err());
    }

    /// ´test:unit:required-strength-refuses-unlisted-forms´
    #[test]
    fn required_strength_refuses_unlisted_forms() {
        assert!(require_strength("probe", &[Strength::Owner, Strength::Container]).is_ok());
        let error = require_strength("probe", &[Strength::Entry]).expect_err("no marker");
        assert!(
            error
                .to_string()
                .starts_with("identity-strength-insufficient: probe accepts [Entry]")
        );
    }

    /// ´test:unit:truncated-identifiers-are-refused´
    #[test]
    fn truncated_identifiers_are_refused() {
        // Revision 1, two sub-authorities, authority 5, then 32 and 544.
        let words = [0x0000_0201, 0x0500_0000, 32, 544];
        assert_eq!(
            sid_in("probe", &words).expect("complete"),
            *Principal::administrators().expect("administrators").sid()
        );
        for length in 0..words.len() {
            assert!(sid_in("probe", &words[..length]).is_err(), "{length}");
        }
        assert!(words_at(&words, 2).is_none());
        assert!(words_at(&words, 20).is_none());
    }
}
