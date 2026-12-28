//! Security descriptors from their text form, and their use at held handles.

use super::handle::{LocalMemory, last_error};
use super::wide;
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, GetSecurityDescriptorLength,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PRESENT, SE_DACL_PROTECTED,
    SetKernelObjectSecurity,
};

/// Self-relative security descriptor in memory of the system.
#[derive(Debug)]
pub struct SecurityDescriptor(LocalMemory);

impl SecurityDescriptor {
    /// Build the descriptor that `sddl` describes.
    ///
    /// # Errors
    /// Returns `internal` with the system value.
    pub fn from_sddl(sddl: &str) -> Result<Self, Refusal> {
        let units = wide::terminated(sddl)?;
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `units` is NUL-terminated, `descriptor` receives one pointer, and
        // the size is not requested.
        #[allow(unsafe_code)]
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                units.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(last_error(Word::Internal));
        }
        // SAFETY: On success the call hands over a `LocalAlloc` allocation.
        #[allow(unsafe_code)]
        let memory = unsafe { LocalMemory::adopt(descriptor) };
        memory.map(Self).ok_or_else(|| Word::Internal.into())
    }

    /// Pointer for a system call, valid while this value lives.
    #[must_use]
    pub const fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_ptr()
    }
}

/// One entry of an access list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AccessEntry {
    /// Type byte; 0 is a plain allowing entry.
    pub(super) kind: u8,
    /// Inheritance flags.
    pub(super) flags: u8,
    /// Access mask.
    pub(super) mask: u32,
    /// Everything after the mask; for a plain entry the binary SID.
    rest: Vec<u8>,
}

impl AccessEntry {
    /// SID of an entry whose type has nothing before or after the SID.
    pub(super) fn sid(&self) -> Option<SidText> {
        sid_text(&self.rest).filter(|_| self.kind <= 1)
    }
}

/// The parts of a descriptor that a rule fixes.
#[derive(Debug)]
struct Parts {
    owner: Option<SidText>,
    protected: bool,
    /// `None` when there is no list, which admits everyone.
    entries: Option<Vec<AccessEntry>>,
}

/// Owner of the object behind `object`.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn owner_of(object: BorrowedHandle<'_>) -> Result<SidText, Refusal> {
    parts_of(object, OWNER_SECURITY_INFORMATION)?
        .owner
        .ok_or_else(|| Word::Internal.into())
}

/// Set the protected access list of `rule` at this one object.
///
/// The call is `SetKernelObjectSecurity`. `SetSecurityInfo` is excluded, because
/// it passes inheritable entries on to existing children. The protection travels
/// in the control bits of the rule.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn apply(object: BorrowedHandle<'_>, rule: &SecurityDescriptor) -> Result<(), Refusal> {
    // SAFETY: The handle is open and the descriptor is complete and stays owned.
    #[allow(unsafe_code)]
    let done = unsafe {
        SetKernelObjectSecurity(
            object.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            rule.as_ptr(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Whether owner, protection and every entry in its order equal `rule`.
///
/// A rule that names no owner compares the access list and its protection only.
///
/// # Errors
/// Returns `internal` when the descriptor of the object is not readable.
pub fn matches(object: BorrowedHandle<'_>, rule: &SecurityDescriptor) -> Result<bool, Refusal> {
    let expected = parse(&bytes_of(rule)).ok_or(Word::Internal)?;
    let found = parts_of(
        object,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
    )?;
    Ok(expected.entries.is_some()
        && expected.entries == found.entries
        && expected.protected == found.protected
        && (expected.owner.is_none() || expected.owner == found.owner))
}

/// Access list of the object; `None` admits everyone.
///
/// # Errors
/// Returns `internal` when the descriptor of the object is not readable.
pub(super) fn access_entries(
    object: BorrowedHandle<'_>,
) -> Result<Option<Vec<AccessEntry>>, Refusal> {
    Ok(parts_of(object, DACL_SECURITY_INFORMATION)?.entries)
}

fn parts_of(object: BorrowedHandle<'_>, parts: u32) -> Result<Parts, Refusal> {
    let mut buffer: Vec<u64> = Vec::new();
    // A second program may grow the descriptor between two calls.
    for _ in 0..4 {
        let capacity = u32::try_from(size_of_val(buffer.as_slice())).map_err(|_| Word::Internal)?;
        let mut needed = 0;
        // SAFETY: The handle is open, the buffer is writable for `capacity` bytes and
        // aligned, and `needed` receives one value.
        #[allow(unsafe_code)]
        let done = unsafe {
            GetKernelObjectSecurity(
                object.as_raw_handle(),
                parts,
                buffer.as_mut_ptr().cast(),
                capacity,
                &raw mut needed,
            )
        };
        if done != 0 {
            let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
            return parse(&bytes).ok_or_else(|| Word::Internal.into());
        }
        let refusal = last_error(Word::Internal);
        if refusal.os != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(refusal);
        }
        buffer = vec![0; needed.div_ceil(8) as usize];
    }
    Err(Refusal::with_os(Word::Internal, ERROR_INSUFFICIENT_BUFFER))
}

fn bytes_of(rule: &SecurityDescriptor) -> Vec<u8> {
    // SAFETY: The descriptor is valid and self-relative, so it lies in one piece of
    // the length that the system names.
    #[allow(unsafe_code)]
    unsafe {
        let length = GetSecurityDescriptorLength(rule.as_ptr()) as usize;
        std::slice::from_raw_parts(rule.as_ptr().cast::<u8>(), length).to_vec()
    }
}

/// Read a self-relative descriptor: control bits at 2, the offset of the owner at
/// 4 and of the access list at 16. Anything outside the bytes is `None`.
fn parse(bytes: &[u8]) -> Option<Parts> {
    let control = u16_at(bytes, 2)?;
    let owner = match u32_at(bytes, 4)? {
        0 => None,
        offset => Some(sid_text(bytes.get(offset as usize..)?)?),
    };
    let list = u32_at(bytes, 16)?;
    let entries = if control & SE_DACL_PRESENT == 0 || list == 0 {
        None
    } else {
        let list = bytes.get(list as usize..)?;
        let mut rest = list.get(8..)?;
        let mut entries = Vec::new();
        for _ in 0..u16_at(list, 4)? {
            let (entry, next) = rest.split_at_checked(usize::from(u16_at(rest, 2)?))?;
            entries.push(AccessEntry {
                kind: *entry.first()?,
                flags: *entry.get(1)?,
                mask: u32_at(entry, 4)?,
                rest: entry.get(8..)?.to_vec(),
            });
            rest = next;
        }
        Some(entries)
    };
    Some(Parts {
        owner,
        protected: control & SE_DACL_PROTECTED != 0,
        entries,
    })
}

/// Text of a binary SID: revision, count, six bytes of authority with the highest
/// first, then the sub-authorities with the lowest byte first.
fn sid_text(bytes: &[u8]) -> Option<SidText> {
    let (&head, rest) = bytes.split_first_chunk::<8>()?;
    let [revision, count, ..] = head;
    let authority = u64::from_be_bytes(head) & 0xFFFF_FFFF_FFFF;
    let mut parts = vec![format!("S-{revision}-{authority}")];
    for index in 0..usize::from(count) {
        parts.push(u32_at(rest, index * 4)?.to_string());
    }
    SidText::parse(&parts.join("-")).ok()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let bytes = bytes.get(offset..)?.first_chunk()?;
    Some(u16::from_le_bytes(*bytes))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::{SecurityDescriptor, access_entries, apply, matches, owner_of, parse};
    use crate::area;
    use crate::entry_mark::SidText;
    use crate::windows::directory::Directory;
    use crate::windows::tree;
    use crate::windows::{setup, token};
    use std::ffi::OsStr;
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

    /// ´test:unit:every-rule-text-is-a-descriptor´
    #[test]
    fn every_rule_text_is_a_descriptor() {
        let sid = SidText::parse("S-1-5-21-1-2-3-4").expect("SID");
        for rule in [
            area::PARENT_RULE,
            area::PROGRAM_FOLDER_RULE,
            setup::MEASURED.folder,
            setup::MEASURED.file,
            area::LOCK_CLOSED_RULE,
            &area::service_rule(&sid),
            &area::lock_open_rule(&sid),
            &area::pipe_rule(std::slice::from_ref(&sid)),
            &area::stage_pipe_rule(&sid),
        ] {
            let descriptor = SecurityDescriptor::from_sddl(rule).expect(rule);
            assert!(!descriptor.as_ptr().is_null());
        }
        assert!(SecurityDescriptor::from_sddl("D:(A;;;").is_err());
    }

    /// ´test:unit:applied-rule-matches-exactly-and-only-itself´
    #[test]
    fn applied_rule_matches_exactly_and_only_itself() {
        let folder = tempfile::tempdir().expect("folder");
        std::fs::write(folder.path().join("file"), []).expect("file");
        let user = token::current_facts().expect("facts").user;
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let access = READ_CONTROL | WRITE_DAC;
        let file = tree::open_child(parent.as_handle(), OsStr::new("file"), access, false)
            .expect("held file");
        let rule = |text: &str| SecurityDescriptor::from_sddl(text).expect("rule");
        let wanted = rule(&format!("D:P(A;;FA;;;SY)(A;;FA;;;{user})"));
        assert!(!matches(file.as_handle(), &wanted).expect("before"));
        apply(file.as_handle(), &wanted).expect("applied");
        assert!(matches(file.as_handle(), &wanted).expect("after"));
        for other in [
            format!("D:(A;;FA;;;SY)(A;;FA;;;{user})"),
            format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"),
            format!("D:P(A;;FA;;;SY)(A;;FR;;;{user})"),
            format!("D:P(A;;FA;;;SY)(D;;FA;;;{user})"),
            format!("O:SYD:P(A;;FA;;;SY)(A;;FA;;;{user})"),
            "D:P(A;;FA;;;SY)".to_owned(),
        ] {
            assert!(
                !matches(file.as_handle(), &rule(&other)).expect(&other),
                "{other}"
            );
        }
        let own = owner_of(file.as_handle()).expect("owner");
        let owned = format!("O:{own}D:P(A;;FA;;;SY)(A;;FA;;;{user})");
        assert!(matches(file.as_handle(), &rule(&owned)).expect("owned"));
        let entries = access_entries(file.as_handle())
            .expect("list")
            .expect("entries");
        assert_eq!(entries[1].sid(), Some(user));
        assert_eq!(entries[1].mask, 0x1f_01ff);
    }

    /// ´test:unit:cut-descriptors-are-refused´
    #[test]
    fn cut_descriptors_are_refused() {
        let descriptor = SecurityDescriptor::from_sddl(area::PARENT_RULE).expect("rule");
        let bytes = super::bytes_of(&descriptor);
        assert!(parse(&bytes).is_some_and(|parts| parts.protected && parts.owner.is_some()));
        for length in 0..bytes.len() {
            assert!(parse(&bytes[..length]).is_none(), "{length}");
        }
    }
}
