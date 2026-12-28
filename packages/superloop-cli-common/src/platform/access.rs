//! Named access rules, set and compared on held objects.
//!
//! A rule replaces the octal mode of the Unix code. It holds allowing entries
//! only and is protected from inheritance, so the complete list is the rule. The
//! creator stays the owner of an object and can change its rule, unless an entry for
//! the owner's rights limits it, as in [`AccessPolicy::loop_area`]; `SYSTEM`,
//! administrators, backup and index services can read regardless. Folder rules do
//! not shield the objects inside, because ordinary accounts bypass traverse
//! checks: every protected object carries its own rule.
//!
//! No operation here touches the children of a directory. An object that existed
//! before a [`Reach::Subtree`] entry was placed keeps the rule it had.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::{
    ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    INHERITED_ACE, NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_AUTO_INHERIT_REQ,
    SE_DACL_AUTO_INHERITED, SE_DACL_PRESENT, SE_DACL_PROTECTED, SE_SELF_RELATIVE,
    SetKernelObjectSecurity, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid,
    WinBuiltinAnyPackageSid, WinBuiltinUsersSid, WinCreatorGroupSid, WinCreatorOwnerRightsSid,
    WinCreatorOwnerSid, WinLocalSystemSid, WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_APPEND_DATA,
    FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA,
    FILE_READ_EA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SECURITY_CREATOR_OWNER_RID,
};

use super::SystemError;
use super::dir::{
    self, Dir, DirError, Disposition, FileIdentity, Kind, OpenRequest, is_directory,
    open_below_closed, open_component,
};
use super::ffi::{SecurityDescriptor, Sid, check, detail};
use super::identity::{
    IdentityError, Principal, malformed, owner_in, read_descriptor, sid_in, sid_words, words_at,
};

/// Why a rule was not set, or what a check found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccessError {
    /// The complete entry lists differ. Both texts name roles, never identifiers.
    #[error("access-policy-mismatch: expected {expected}, found {found}")]
    Mismatch { expected: String, found: String },
    /// A principal outside the trusted set can replace, delete or re-rule the object.
    #[error("untrusted-replacer: {found}")]
    UntrustedReplacer { found: String },
    /// A principal outside the trusted set can read the object or give itself that right.
    #[error("untrusted-reader: {found}")]
    UntrustedReader { found: String },
    /// The rule already names the principal of a further entry. Rights are never merged.
    #[error("the rule already names this principal")]
    PrincipalRepeated,
    /// An observed rule holds something that no [`AccessPolicy`] states. The text names
    /// roles, never identifiers.
    #[error("the rule is not expressible as a policy: {found}")]
    NotExpressible { found: String },
    /// The directory passes no entry on to new children of the kind, so the host would
    /// give them the default rule of the creating token.
    #[error("the directory passes no entry on to new children of this kind")]
    NothingInherited,
    /// The principal cannot stand for the mark of a loop: it is the calling account,
    /// `SYSTEM` or a stand-in for a creator or an owner.
    #[error("the principal is not the mark of a loop")]
    NoMark,
    /// The object behind the handle is not the one that received the grant, or
    /// its entry is gone or changed.
    #[error("the grant is not present on this object")]
    GrantAbsent,
    /// The rule holds something that keeps [`revoke_principal`] from showing that the
    /// principal has no entry left. Nothing changed. The text names no identifier.
    #[error("the principal's entries cannot be withdrawn from this rule: {found}")]
    NotWithdrawable { found: String },
    /// The object carries entries for the principal that the host marks as inherited.
    /// They stay, also after a withdrawal at the directory that passed them on, because
    /// no operation here reaches existing children. [`apply`] with a complete rule for
    /// this object removes them. The principal's own entries, `removed` in number, are gone.
    #[error("the principal keeps inherited entries: {found}; own entries removed: {removed}")]
    EntryInherited { found: String, removed: usize },
    /// The object already carries the entry that a grant would add. The host keeps
    /// equal allowing entries once, so a withdrawal would also remove the earlier one.
    #[error("the object already carries an equal entry")]
    EntryPresent,
    /// A grant failed for `cause` after its entry may have been written, and the
    /// earlier list was not shown to be back. The object can be open to the
    /// principal until the entry is removed.
    #[error("the entry of a failed grant may remain, after: {}", detail(cause))]
    GrantUnsettled {
        cause: SystemError,
        #[source]
        source: Box<Self>,
    },
    #[error(transparent)]
    Dir(#[from] DirError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    System(#[from] SystemError),
}

/// Rights of one entry. `Traverse`, `Deposit` and `Populate` exist for directories only;
/// on a file they are refused with [`DirError::KindMismatch`], because the same bits
/// would mean executing and writing it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rights {
    /// Everything, including deletion and changing the rule.
    Full,
    /// Read, write, create and delete, without changing the rule. Deleting covers
    /// the object that carries the entry; a child with its own rule is deleted
    /// only by those whom that rule allows.
    Modify,
    /// Read content or list entries, and execute or traverse.
    Read,
    /// Traverse a directory and read its attributes and rule, without listing.
    Traverse,
    /// `Traverse` plus creating entries, without removing entries that others
    /// made. A depositor holds the directory with [`super::dir::Access::Traverse`],
    /// which suffices for [`create_new_with`].
    Deposit,
    /// List and traverse a directory, create entries, and remove or rename children
    /// that anyone made. Deleting the directory itself and changing its rule or its
    /// attributes are not included. [`AccessPolicy::shared_folder`] states what follows.
    Populate,
    /// Read the rule and nothing else. For the stand-in of the owner this takes away the
    /// owner's own right to change the rule.
    ReadRule,
}

impl Rights {
    /// Every value with its word for messages.
    const NAMED: [(Self, &'static str); 7] = [
        (Self::Full, "full"),
        (Self::Modify, "modify"),
        (Self::Read, "read"),
        (Self::Traverse, "traverse"),
        (Self::Deposit, "deposit"),
        (Self::Populate, "populate"),
        (Self::ReadRule, "read-rule"),
    ];

    /// The specific Windows rights. Generic bits are absent because the host would
    /// replace them and the exact comparison would then fail.
    const fn mask(self) -> u32 {
        match self {
            Self::Full => FILE_ALL_ACCESS,
            Self::Modify => FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
            Self::Read => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            Self::Traverse => FILE_GENERIC_EXECUTE,
            Self::Deposit => FILE_GENERIC_EXECUTE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY,
            Self::Populate => {
                FILE_GENERIC_READ
                    | FILE_GENERIC_EXECUTE
                    | FILE_ADD_FILE
                    | FILE_ADD_SUBDIRECTORY
                    | FILE_DELETE_CHILD
            }
            Self::ReadRule => READ_CONTROL,
        }
    }

    const fn directory_only(self) -> bool {
        matches!(self, Self::Traverse | Self::Deposit | Self::Populate)
    }

    /// The words for a mask in messages.
    fn text(mask: u32) -> String {
        Self::NAMED
            .into_iter()
            .find(|(rights, _)| rights.mask() == mask)
            .map_or_else(|| format!("mask {mask:#010x}"), |(_, name)| name.to_owned())
    }
}

/// Which objects one entry covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reach {
    /// The object alone.
    Object,
    /// The object and what is created below it later. A moved object keeps the
    /// rule it had. `Traverse`, `Deposit` and `Populate` pass to directories only. On
    /// a file this equals `Object`.
    ///
    /// The host marks a passed entry as inherited only below a directory whose own
    /// list carries the host's auto-inheritance mark. An [`AccessPolicy`] does not carry
    /// it, so the passed entry looks like one that was placed on the child itself. Where
    /// another tool set the mark, [`grant`] and the withdrawals keep it.
    Subtree,
    /// What is created below the directory later, without the directory itself. Refused
    /// on a file with [`DirError::KindMismatch`], because the entry would apply to it.
    Below,
}

/// One allowing entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessEntry {
    pub principal: Principal,
    pub rights: Rights,
    pub reach: Reach,
}

impl AccessEntry {
    fn ace(&self, operation: &'static str, directory: bool) -> Result<Ace, AccessError> {
        if (self.rights.directory_only() || self.reach == Reach::Below) && !directory {
            return Err(DirError::KindMismatch.into());
        }
        let passing = if self.rights.directory_only() {
            CONTAINER_INHERIT_ACE
        } else {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        };
        let flags = match self.reach {
            Reach::Subtree if directory => passing,
            Reach::Subtree | Reach::Object => 0,
            Reach::Below => passing | INHERIT_ONLY_ACE,
        };
        Ok(Ace::new(
            operation,
            ACCESS_ALLOWED_ACE_TYPE,
            flags,
            self.rights.mask(),
            &self.principal,
        )?)
    }
}

/// A complete, protected list of allowing entries, and the object's owner.
///
/// The owner can always change the rule, unless an entry for the owner's rights limits
/// it; of the constructors only [`AccessPolicy::loop_area`] sets one. The owner must be an
/// identity that the calling token may assign, which its own user is; for another owner the
/// host refuses.
///
/// The constructors name the modes that the Unix code uses. They add no implicit
/// entry: a rule grants exactly what its constructor lists. A repeated entry counts
/// once, as the host stores it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessPolicy {
    owner: Principal,
    entries: Vec<AccessEntry>,
}

impl AccessPolicy {
    /// Modes 0600 and 0700: the owner alone.
    #[must_use]
    pub fn owner_only(owner: Principal) -> Self {
        Self::of(owner, [])
    }

    /// Modes 0640 and 0750: the owner, and one principal that reads.
    #[must_use]
    pub fn owner_and_readers(owner: Principal, readers: Principal) -> Self {
        Self::of(owner, [(readers, Rights::Read)])
    }

    /// Mode 0711: the owner, and one principal that traverses without listing.
    #[must_use]
    pub fn traverse(owner: Principal, others: Principal) -> Self {
        Self::of(owner, [(others, Rights::Traverse)])
    }

    /// Mode 1770: the owner, and one principal that deposits entries but cannot
    /// remove those of others.
    ///
    /// A deposited object is owned by its depositor and carries the rule that the
    /// depositor gave it. The right to create files also lets a depositor turn the
    /// directory into a link while it is empty; [`Dir`] refuses to open it then, and a
    /// value that was held before serves nothing below it any more, as in
    /// [`AccessPolicy::shared_folder`].
    #[must_use]
    pub fn drop_box(owner: Principal, depositors: Principal) -> Self {
        Self::of(owner, [(depositors, Rights::Deposit)])
    }

    /// Modes 0644 and 0755: the owner, and every principal in `readers`. The
    /// caller names the readers, so no entry for the whole host appears unasked.
    #[must_use]
    pub fn public_read(owner: Principal, readers: impl IntoIterator<Item = Principal>) -> Self {
        Self::of(
            owner,
            readers.into_iter().map(|reader| (reader, Rights::Read)),
        )
    }

    /// The owner, and one principal that reads, writes and deletes the object without
    /// changing its rule. For a file, and with [`AccessPolicy::for_subtree`] also for a
    /// directory and what is created below it.
    #[must_use]
    pub fn owner_and_writer(owner: Principal, writer: Principal) -> Self {
        Self::of(owner, [(writer, Rights::Modify)])
    }

    /// A directory that the owner and one participant fill and empty together. The
    /// participant has [`Rights::Populate`].
    ///
    /// 1. Nothing here proves who made an entry. The participant can remove a file of the
    ///    owner and place its own under the same name. A container carries the owner's
    ///    account as its user, so the recorded owner of a file does not tell them apart
    ///    either.
    /// 2. Whoever creates children can create links. Readers open what lies in such a
    ///    directory without following links, as [`Dir`] does.
    /// 3. The right to create files also turns the directory itself into a link while it
    ///    is empty; [`Dir`] refuses to open it then. An entry that keeps the directory
    ///    from being empty does not help, because the participant can remove it.
    ///
    /// A [`Dir`] that was held before the directory became a link does not reach the
    /// target. Measured on Windows 11 build 26300 with a junction: the host refuses every
    /// open, creation and move into the directory through such a value with
    /// `ERROR_CANT_RESOLVE_FILENAME`, whatever its [`super::dir::Access`]. A participant
    /// can therefore stop the steps through a held value but not redirect them. A symbolic
    /// link was not measured; its creation takes a privilege or the host's developer mode.
    ///
    /// A path is not covered. The one from [`Dir::current_path`] follows the link into the
    /// participant's target, so what is opened by it needs a comparison of identities with
    /// the held value. A use that allows none, such as the working directory of a start,
    /// is not protected.
    ///
    /// Unmeasured: that a container removes and renames a child of the owner but does not
    /// remove the directory, and whether renaming needs an entry for the participant on the
    /// child itself.
    #[must_use]
    pub fn shared_folder(owner: Principal, participant: Principal) -> Self {
        Self::of(owner, [(participant, Rights::Populate)])
    }

    /// The folder of a loop's private area, exactly as the entry service creates it.
    ///
    /// `SYSTEM` owns the folder. The mark fills and empties it but cannot delete, move or
    /// rule it, and has every right on what is created below. The entry for the owner's
    /// rights keeps the account, which owns what an entered process creates, from changing
    /// the rule of those objects from outside of an entry. The account itself has no entry.
    ///
    /// The rule names the mark twice, so [`ObservedRule::to_policy`] does not state it.
    ///
    /// # Errors
    /// `NoMark` when the principal is the calling account, `SYSTEM` or a stand-in for a
    /// creator or an owner. Any other principal is taken as named; the mark comes from
    /// [`Principal::for_role`]. `Identity` or `System` when the host does not supply an
    /// identity.
    pub fn loop_area(mark: Principal) -> Result<Self, AccessError> {
        Self::area(Principal::system()?, mark)
    }

    /// The rule of [`AccessPolicy::loop_area`] for an owner that the caller may assign.
    fn area(owner: Principal, mark: Principal) -> Result<Self, AccessError> {
        let mut policy = Self::area_content(owner, mark.clone())?;
        // The mark's complete rights begin below the folder.
        policy.entries[1].reach = Reach::Below;
        policy.entries.insert(
            1,
            AccessEntry {
                principal: mark,
                rights: Rights::Populate,
                reach: Reach::Object,
            },
        );
        Ok(policy)
    }

    /// The entries that an area passes on, for an object of `owner` below it.
    fn area_content(owner: Principal, mark: Principal) -> Result<Self, AccessError> {
        let system = Principal::system()?;
        if mark == system || mark == Principal::current()? || stand_in(&mark).is_some() {
            return Err(AccessError::NoMark);
        }
        let owner_rights = Principal::from_sid(Sid::well_known(
            "access::loop_area",
            WinCreatorOwnerRightsSid,
        )?);
        let entries = [
            (system, Rights::Full),
            (mark, Rights::Full),
            (owner_rights, Rights::ReadRule),
        ]
        .map(|(principal, rights)| AccessEntry {
            principal,
            rights,
            reach: Reach::Subtree,
        })
        .into();
        Ok(Self { owner, entries })
    }

    /// Add one entry with rights and a reach of its own.
    ///
    /// [`AccessPolicy::for_subtree`] extends every entry that is present, so a caller who
    /// wants one entry to stay on the directory calls it first. A right that the object's
    /// kind lacks is refused when the rule is used.
    ///
    /// # Errors
    /// `PrincipalRepeated` when the rule already names the principal, also with equal
    /// rights.
    pub fn with_entry(mut self, entry: AccessEntry) -> Result<Self, AccessError> {
        if self
            .entries
            .iter()
            .any(|present| present.principal == entry.principal)
        {
            return Err(AccessError::PrincipalRepeated);
        }
        self.entries.push(entry);
        Ok(self)
    }

    /// Extend every entry to objects that are created below the directory later. An entry
    /// of [`Reach::Below`] covers them already and stays off the directory itself.
    #[must_use]
    pub fn for_subtree(mut self) -> Self {
        for entry in &mut self.entries {
            if entry.reach == Reach::Object {
                entry.reach = Reach::Subtree;
            }
        }
        self
    }

    /// The complete list, in the order of the constructor.
    #[must_use]
    pub fn entries(&self) -> &[AccessEntry] {
        &self.entries
    }

    fn of(owner: Principal, others: impl IntoIterator<Item = (Principal, Rights)>) -> Self {
        let mut entries = Vec::new();
        for (principal, rights) in std::iter::once((owner.clone(), Rights::Full)).chain(others) {
            let entry = AccessEntry {
                principal,
                rights,
                reach: Reach::Object,
            };
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }
        Self { owner, entries }
    }

    fn aces(&self, operation: &'static str, directory: bool) -> Result<Vec<Ace>, AccessError> {
        self.entries
            .iter()
            .map(|entry| entry.ace(operation, directory))
            .collect()
    }

    /// The owner and the protected list as one descriptor.
    fn descriptor(
        &self,
        operation: &'static str,
        directory: bool,
    ) -> Result<SecurityDescriptor, AccessError> {
        let mut text = format!("O:{}D:P", self.owner.sid().to_text(operation)?);
        for (entry, ace) in self.entries.iter().zip(self.aces(operation, directory)?) {
            let object = if ace.has(OBJECT_INHERIT_ACE) {
                "OI"
            } else {
                ""
            };
            let container = if ace.has(CONTAINER_INHERIT_ACE) {
                "CI"
            } else {
                ""
            };
            let only = if ace.has(INHERIT_ONLY_ACE) { "IO" } else { "" };
            let sid = entry.principal.sid().to_text(operation)?;
            text.extend([
                "(A;",
                object,
                container,
                only,
                &format!(";{:#x};;;{sid})", ace.mask()),
            ]);
        }
        Ok(SecurityDescriptor::from_sddl(operation, &text)?)
    }

    /// Name a principal by its place in this rule or by its host role.
    fn role(&self, principal: &Principal) -> String {
        if *principal == self.owner {
            return "owner".to_owned();
        }
        if let Some(name) = host_role(principal) {
            return name.to_owned();
        }
        self.entries
            .iter()
            .position(|entry| entry.principal == *principal)
            .map_or_else(
                || "an unlisted principal".to_owned(),
                |place| format!("listed principal {place}"),
            )
    }

    fn describe(&self, owner: &Principal, protected: bool, aces: Option<&[Ace]>) -> String {
        let protection = if protected {
            "protected"
        } else {
            "unprotected"
        };
        let list = aces.map_or_else(
            || "no list, which allows everyone everything".to_owned(),
            |aces| {
                let entries = aces.iter().map(|ace| self.describe_ace(ace));
                format!("[{}]", entries.collect::<Vec<_>>().join(", "))
            },
        );
        format!("owned by {}, {protection}, {list}", self.role(owner))
    }

    fn describe_ace(&self, ace: &Ace) -> String {
        let principal = ace.principal.as_ref().map_or_else(
            || format!("entry of type {}", ace.kind()),
            |principal| self.role(principal),
        );
        let mut text = format!("{principal} {}", Rights::text(ace.mask()));
        for (present, note) in [
            (ace.kind() == ACCESS_DENIED_ACE_TYPE, " denied"),
            (ace.has(INHERITED_ACE), " inherited"),
            (ace.has(CONTAINER_INHERIT_ACE), " for directories below"),
            (ace.has(OBJECT_INHERIT_ACE), " for files below"),
            (ace.has(INHERIT_ONLY_ACE), " only"),
            (ace.has(NO_PROPAGATE_INHERIT_ACE), " for one level"),
        ] {
            if present {
                text += note;
            }
        }
        text
    }
}

/// The role of an identity that every host defines, for messages.
fn host_role(principal: &Principal) -> Option<&'static str> {
    [
        (WinLocalSystemSid, "SYSTEM"),
        (WinBuiltinAdministratorsSid, "administrators"),
        (WinWorldSid, "everyone"),
        (WinAuthenticatedUserSid, "authenticated users"),
        (WinBuiltinUsersSid, "users"),
        (WinBuiltinAnyPackageSid, "all containers"),
        (WinCreatorOwnerSid, "creator owner"),
        (WinCreatorGroupSid, "creator group"),
        (WinCreatorOwnerRightsSid, "owner rights"),
    ]
    .into_iter()
    .find(|(kind, _)| {
        Sid::well_known("access::host_role", *kind).is_ok_and(|sid| sid == *principal.sid())
    })
    .map(|(_, name)| name)
    .or_else(|| {
        Principal::installer()
            .is_ok_and(|installer| installer == *principal)
            .then_some("installer")
    })
}

/// The number of a stand-in from the creator authority (`S-1-3-`), or `None` for an
/// ordinary identity. An entry for a stand-in names whoever creates or owns an object.
fn stand_in(principal: &Principal) -> Option<u32> {
    // Revision 1 with one sub-authority, then the last four bytes of the authority.
    match sid_words(principal.sid())[..] {
        [0x0000_0101, 0x0300_0000, number] => Some(number),
        _ => None,
    }
}

/// One entry in the host's binary form. The words are kept whole, so that an
/// entry of a type that this module does not interpret survives a rewrite.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Ace {
    words: Vec<u32>,
    /// Present for the plain allowing and denying types only.
    principal: Option<Principal>,
}

impl Ace {
    fn new(
        operation: &'static str,
        kind: u32,
        flags: u32,
        mask: u32,
        principal: &Principal,
    ) -> Result<Self, SystemError> {
        let mut words = vec![0, mask];
        words.extend(sid_words(principal.sid()));
        let size =
            u16::try_from(size_of_val(words.as_slice())).map_err(|_| malformed(operation))?;
        words[0] = kind | (flags << 8) | (u32::from(size) << 16);
        Ok(Self {
            words,
            principal: Some(principal.clone()),
        })
    }

    /// Split the first entry off a list. An entry has at least a header and a mask.
    fn split<'a>(
        operation: &'static str,
        list: &'a [u32],
    ) -> Result<(Self, &'a [u32]), SystemError> {
        let size = list.first().map_or(0, |header| header >> 16) as usize;
        let (words, rest) = Some(size)
            .filter(|size| size.is_multiple_of(4) && *size >= 8)
            .and_then(|size| list.split_at_checked(size / 4))
            .ok_or_else(|| malformed(operation))?;
        let mut ace = Self {
            words: words.to_vec(),
            principal: None,
        };
        if [ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE].contains(&ace.kind()) {
            ace.principal = Some(Principal::from_sid(sid_in(operation, &words[2..])?));
        }
        Ok((ace, rest))
    }

    fn kind(&self) -> u32 {
        self.words[0] & 0xff
    }

    fn has(&self, flag: u32) -> bool {
        (self.words[0] >> 8) & flag != 0
    }

    fn mask(&self) -> u32 {
        self.words[1]
    }

    /// Whether the entry takes part in access to the object that carries it.
    fn applies_here(&self) -> bool {
        !self.has(INHERIT_ONLY_ACE)
    }

    /// Whether the entry takes part in access to a new child of the kind.
    ///
    /// An entry that passes to files alone reaches a new directory only as something to
    /// hand on, so it does not count there.
    fn passes_to(&self, children: Kind) -> bool {
        self.has(match children {
            Kind::Directory => CONTAINER_INHERIT_ACE,
            Kind::File => OBJECT_INHERIT_ACE,
        })
    }
}

/// The rule that an object carries, read in one call.
#[derive(Debug, Eq, PartialEq)]
struct HeldRule {
    owner: Principal,
    control: u16,
    revision: u32,
    /// Absent when the object has no list, which allows everyone everything. An
    /// empty list allows nobody anything.
    aces: Option<Vec<Ace>>,
}

impl HeldRule {
    fn read(operation: &'static str, object: BorrowedHandle<'_>) -> Result<Self, SystemError> {
        let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        Self::parse(operation, &read_descriptor(operation, object, parts)?)
    }

    /// Interpret a self-relative descriptor: revision and control, then the byte
    /// offsets of owner, group, audit list and access list.
    fn parse(operation: &'static str, words: &[u32]) -> Result<Self, SystemError> {
        let &[first, _, _, _, offset, ..] = words else {
            return Err(malformed(operation));
        };
        let [_, _, low, high] = first.to_le_bytes();
        let control = u16::from_le_bytes([low, high]);
        let owner = owner_in(operation, words)?;
        if control & SE_DACL_PRESENT == 0 || offset == 0 {
            return Ok(Self {
                owner,
                control,
                revision: ACL_REVISION,
                aces: None,
            });
        }
        let Some(&[header, count, ref list @ ..]) = words_at(words, offset) else {
            return Err(malformed(operation));
        };
        let mut list = list;
        let mut aces = Vec::new();
        for _ in 0..count & 0xffff {
            let (ace, rest) = Ace::split(operation, list)?;
            aces.push(ace);
            list = rest;
        }
        Ok(Self {
            owner,
            control,
            revision: header & 0xff,
            aces: Some(aces),
        })
    }

    const fn protected(&self) -> bool {
        self.control & SE_DACL_PROTECTED != 0
    }

    /// Whether a new child of the kind takes a rule from this one. An absent list passes
    /// nothing on.
    fn passes_to(&self, children: Kind) -> bool {
        self.aces
            .as_ref()
            .is_some_and(|aces| aces.iter().any(|ace| ace.passes_to(children)))
    }

    /// Encode a descriptor that replaces the list and keeps its inheritance state.
    fn with_aces(&self, operation: &'static str, aces: &[Ace]) -> Result<Vec<u32>, SystemError> {
        let mut control = SE_SELF_RELATIVE | SE_DACL_PRESENT | (self.control & SE_DACL_PROTECTED);
        if self.control & SE_DACL_AUTO_INHERITED != 0 {
            // The host keeps the inherited state only when the request bit is set.
            control |= SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;
        }
        let list = aces.iter().flat_map(|ace| &ace.words).copied();
        let mut words = vec![1 | (u32::from(control) << 16), 0, 0, 0, 20, 0, 0];
        words.extend(list);
        let size = u16::try_from(size_of_val(&words[5..])).map_err(|_| malformed(operation))?;
        words[5] = self.revision | (u32::from(size) << 16);
        words[6] = u32::try_from(aces.len()).map_err(|_| malformed(operation))?;
        Ok(words)
    }
}

/// The owner and the rule that an object carried when it was read, as one value.
///
/// Equal values have the same owner, the same kind of object, the same protection from
/// inheritance and the same entries in the same order with their inheritance flags. The
/// host's auto-inheritance mark on the list has no effect on access and is not compared.
///
/// The debug text names roles, never identifiers, so different values can read alike.
#[derive(Clone, Eq, PartialEq)]
pub struct ObservedRule {
    owner: Principal,
    /// The same bits mean other rights on the other kind of object.
    directory: bool,
    protected: bool,
    aces: Option<Vec<Ace>>,
}

impl ObservedRule {
    /// State the rule as a policy that [`verify_exact`] accepts for the same object.
    ///
    /// # Errors
    /// `NotExpressible` when the object inherits its rule or has no list, and for an
    /// entry that denies, that is inherited, that passes to children alone, that this
    /// module does not interpret, or whose rights have no name here.
    pub fn to_policy(&self) -> Result<AccessPolicy, AccessError> {
        self.aces
            .as_ref()
            .filter(|_| self.protected)
            .and_then(|aces| aces.iter().map(|ace| self.entry(ace)).collect())
            .map(|entries| AccessPolicy {
                owner: self.owner.clone(),
                entries,
            })
            .ok_or_else(|| AccessError::NotExpressible { found: self.text() })
    }

    /// The named entry whose binary form is exactly `ace`.
    fn entry(&self, ace: &Ace) -> Option<AccessEntry> {
        let principal = ace.principal.as_ref()?;
        [Reach::Object, Reach::Subtree]
            .into_iter()
            .flat_map(|reach| Rights::NAMED.map(|(rights, _)| (rights, reach)))
            .map(|(rights, reach)| AccessEntry {
                principal: principal.clone(),
                rights,
                reach,
            })
            .find(|entry| {
                entry
                    .ace("access::to_policy", self.directory)
                    .is_ok_and(|named| named == *ace)
            })
    }

    fn text(&self) -> String {
        let roles = AccessPolicy {
            owner: self.owner.clone(),
            entries: Vec::new(),
        };
        roles.describe(&self.owner, self.protected, self.aces.as_deref())
    }
}

impl fmt::Debug for ObservedRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ObservedRule({})", self.text())
    }
}

/// Whether both lists hold the same entries equally often. The order of allowing
/// entries has no effect, and any other entry differs from an expected one.
fn same_entries(expected: &[Ace], found: &[Ace]) -> bool {
    let count = |list: &[Ace], ace: &Ace| list.iter().filter(|other| *other == ace).count();
    expected.len() == found.len()
        && expected
            .iter()
            .all(|ace| count(expected, ace) == count(found, ace))
}

/// Write parts of a descriptor to one object. Unlike `SetSecurityInfo`, the call
/// never rewrites the rules of existing children.
///
/// # Safety
/// `descriptor` points to a complete, valid descriptor that holds the named parts
/// and stays unchanged during the call.
#[allow(unsafe_code)]
unsafe fn set_descriptor(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    parts: OBJECT_SECURITY_INFORMATION,
    descriptor: PSECURITY_DESCRIPTOR,
) -> Result<(), SystemError> {
    // SAFETY: the handle is open while borrowed; the caller vouches for the rest.
    check(operation, unsafe {
        SetKernelObjectSecurity(object.as_raw_handle(), parts, descriptor)
    })
}

/// Replace the list of an object and confirm that the host keeps exactly it.
#[allow(unsafe_code)]
fn replace_aces(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    before: &HeldRule,
    aces: &[Ace],
) -> Result<(), SystemError> {
    let mut words = before.with_aces(operation, aces)?;
    // SAFETY: the words hold a self-relative descriptor with a list, aligned to
    // four, and live until the call returns.
    unsafe {
        set_descriptor(
            operation,
            object,
            DACL_SECURITY_INFORMATION,
            words.as_mut_ptr().cast(),
        )
    }?;
    if HeldRule::read(operation, object)?.aces.as_deref() == Some(aces) {
        Ok(())
    } else {
        Err(SystemError::new(
            operation,
            io::Error::other("the object carries another access list than the one written"),
        ))
    }
}

/// Mark of one placed grant, needed to withdraw exactly that grant.
#[derive(Debug)]
#[must_use = "a grant without its mark cannot be withdrawn"]
pub struct Grant {
    pub(super) object: FileIdentity,
    pub(super) entry: AccessEntry,
}

impl Grant {
    /// The object that received the grant.
    #[must_use]
    pub const fn object(&self) -> FileIdentity {
        self.object
    }

    /// The entry that the grant added.
    #[must_use]
    pub const fn entry(&self) -> &AccessEntry {
        &self.entry
    }
}

/// Create one object with the rule and compare the rule that the host stored.
fn create(
    operation: &'static str,
    parent: &Dir,
    name: &OsStr,
    policy: &AccessPolicy,
    (kind, desired_access, share): (Kind, u32, u32),
) -> Result<OwnedHandle, AccessError> {
    let descriptor = policy.descriptor(operation, kind == Kind::Directory)?;
    let request = OpenRequest {
        kind,
        desired_access,
        share,
        disposition: Disposition::CreateNew(&descriptor),
    };
    let handle = open_component(parent.as_handle(), name, &request)?;
    verify_exact(handle.as_handle(), policy)?;
    Ok(handle)
}

/// Create a directory that carries the rule from its first moment.
///
/// The returned value has [`super::dir::Access::Write`] and keeps the directory's
/// name, as every [`Dir`] does. Changing the rule later takes a second value with
/// [`super::dir::Access::Manage`].
///
/// # Errors
/// `Dir(AlreadyExists)` when the name is taken; `Dir(KindMismatch)` for a right
/// that the object's kind lacks; other `Dir` errors; `System`, also when the rule
/// names an owner that the token may not assign. `Mismatch` when the host stored
/// another rule; the new, empty object then remains under its name.
pub fn create_dir_with(
    parent: &Dir,
    name: &OsStr,
    policy: &AccessPolicy,
) -> Result<Dir, AccessError> {
    let form = (
        Kind::Directory,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    );
    create("access::create_dir_with", parent, name, policy, form).map(Dir::from_handle)
}

/// Create a file that carries the rule from its first moment, open for reading
/// and writing.
///
/// Files with a protection need are created in their final directory. A file that
/// is moved in keeps the rule of the place where it was created. The file shares
/// reading, writing and deletion, as [`Dir::open_file`] does.
///
/// # Errors
/// The errors of [`create_dir_with`].
pub fn create_new_with(
    parent: &Dir,
    name: &OsStr,
    policy: &AccessPolicy,
) -> Result<File, AccessError> {
    let form = (
        Kind::File,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    );
    create("access::create_new_with", parent, name, policy, form).map(File::from)
}

/// Create a file, open for reading and writing, whose rule the host takes from the
/// directory. The file shares reading, writing and deletion.
///
/// A file with a protection need is created with [`create_new_with`], never with this
/// operation. The caller is the recorded owner, also with an elevated token.
///
/// The directory must pass at least one entry on to files. [`AccessPolicy::loop_area`] does
/// so from the start, the other constructors only after [`AccessPolicy::for_subtree`], and
/// an entry of [`AccessPolicy::with_entry`] by its reach. Without such an entry the host would
/// apply the default rule of the creating token, which can admit further processes of
/// the same logon. The rule is read from the held directory before the creation: whoever
/// may change it can do so between the two steps.
///
/// # Errors
/// `NothingInherited`, and nothing is created then; `Dir(AlreadyExists)`,
/// `Dir(NameRefused)` and other `Dir` errors; `Identity` when the caller's own identity
/// cannot be read; `System`.
pub fn create_new_inheriting(parent: &Dir, name: &OsStr) -> Result<File, AccessError> {
    let operation = "access::create_new_inheriting";
    if !HeldRule::read(operation, parent.as_handle())?.passes_to(Kind::File) {
        return Err(AccessError::NothingInherited);
    }
    let descriptor = inheriting_descriptor(operation)?;
    let request = OpenRequest {
        kind: Kind::File,
        desired_access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        disposition: Disposition::CreateNew(&descriptor),
    };
    Ok(open_component(parent.as_handle(), name, &request).map(File::from)?)
}

/// A descriptor that names the caller as owner and no access list, so that the host
/// applies the list that the directory passes on.
pub(super) fn inheriting_descriptor(
    operation: &'static str,
) -> Result<SecurityDescriptor, IdentityError> {
    let owner = Principal::current()?.sid().to_text(operation)?;
    Ok(SecurityDescriptor::from_sddl(
        operation,
        &format!("O:{owner}"),
    )?)
}

/// Replace the rule of a held object. The handle needs [`super::dir::Access::Manage`].
///
/// The change covers this object; existing children keep their own rules. Handles
/// that are already open keep the access they were opened with. The owner is
/// written only if it differs, which needs `WRITE_OWNER` beyond `Manage`; without
/// it the host refuses and nothing changes.
///
/// # Errors
/// `System` when the host refuses the change; `Dir(KindMismatch)` for a right that
/// the object's kind lacks; `Mismatch` when the host stored another rule.
#[allow(unsafe_code)]
pub fn apply(object: BorrowedHandle<'_>, policy: &AccessPolicy) -> Result<(), AccessError> {
    let operation = "access::apply";
    let descriptor = policy.descriptor(operation, is_directory(operation, object)?)?;
    let mut parts = DACL_SECURITY_INFORMATION;
    if Principal::owner_of(object)? != policy.owner {
        parts |= OWNER_SECURITY_INFORMATION;
    }
    // SAFETY: the host built the descriptor with an owner and a list, and
    // `descriptor` keeps it alive until the call returns.
    unsafe { set_descriptor(operation, object, parts, descriptor.as_ptr()) }?;
    verify_exact(object, policy)
}

/// Compare the complete rule of a held object with the expected one.
///
/// Owner, protection from inheritance, every entry and its mask must agree. An
/// additional, missing, denying or inherited entry is a mismatch, and so is an
/// absent list. The order of entries and the primary group have no effect on access
/// and are not compared. The result holds for the moment of the call, because the
/// owner can change the rule afterwards.
///
/// # Errors
/// `Mismatch`; `Dir(KindMismatch)` when the rule holds a right that the object's
/// kind lacks; `System` when the rule cannot be read.
pub fn verify_exact(object: BorrowedHandle<'_>, policy: &AccessPolicy) -> Result<(), AccessError> {
    let operation = "access::verify_exact";
    let expected = policy.aces(operation, is_directory(operation, object)?)?;
    let found = HeldRule::read(operation, object)?;
    let aces = found.aces.as_deref();
    if found.owner == policy.owner
        && found.protected()
        && aces.is_some_and(|aces| same_entries(&expected, aces))
    {
        return Ok(());
    }
    Err(AccessError::Mismatch {
        expected: policy.describe(&policy.owner, true, Some(&expected)),
        found: policy.describe(&found.owner, found.protected(), aces),
    })
}

/// Check that a held object carries exactly what the area of a loop passes on to it.
///
/// The object lies at any depth below the folder of [`open_area`], and the caller opened it
/// through [`Dir`], which refuses links. Its list must hold the complete rights of
/// `SYSTEM` and of the mark and the bound on the owner's rights, and nothing else, so an
/// entry for the account itself is refused. The rule must be inherited, not protected, and
/// the owner must be the calling account or `SYSTEM`. The host's mark for inherited entries
/// has no effect on access and is not compared.
///
/// A program that sets a rule of its own takes its file out of the area's protection; this
/// check finds that afterwards and undoes nothing. The folder of the area itself carries
/// another rule and is refused. The result holds for the moment of the call.
///
/// # Errors
/// `Mismatch`; `NoMark` as for [`AccessPolicy::loop_area`]; `Identity` or `System` when
/// the rule or an identity cannot be read.
pub fn verify_inherits_area(
    object: BorrowedHandle<'_>,
    mark: &Principal,
) -> Result<(), AccessError> {
    let operation = "access::verify_inherits_area";
    let found = HeldRule::read(operation, object)?;
    let system = Principal::system()?;
    let owner = if found.owner == system {
        system
    } else {
        Principal::current()?
    };
    let policy = AccessPolicy::area_content(owner, mark.clone())?;
    let expected = policy.aces(operation, is_directory(operation, object)?)?;
    if found.owner == policy.owner && passed_on(&found, &expected) {
        return Ok(());
    }
    Err(AccessError::Mismatch {
        expected: policy.describe(&policy.owner, false, Some(&expected)),
        found: policy.describe(&found.owner, found.protected(), found.aces.as_deref()),
    })
}

/// Whether an unprotected rule holds the expected entries, marked as inherited or not.
fn passed_on(rule: &HeldRule, expected: &[Ace]) -> bool {
    let plain = |ace: &Ace| {
        let mut ace = ace.clone();
        ace.words[0] &= !(INHERITED_ACE << 8);
        ace
    };
    !rule.protected()
        && rule
            .aces
            .as_ref()
            .is_some_and(|aces| same_entries(expected, &aces.iter().map(plain).collect::<Vec<_>>()))
}

/// Hold the folder of a loop's private area, whose parents the caller may not open.
///
/// The entry service closes every folder above an area, also to a process that entered the
/// loop. This operation therefore opens the folder by its path, follows no link, neither at
/// the last name nor above it, and compares owner and rule with
/// [`AccessPolicy::loop_area`] at the held handle. The path is the one that the service
/// names; a spelling that differs in more than the case of ASCII letters, such as an 8.3
/// short name, is refused.
///
/// The value has [`super::dir::Access::Write`]. What lies below is judged by
/// [`verify_inherits_area`], object by object. The rule admits only `SYSTEM` and the mark,
/// but success does not name the strength of the caller: an entered process asks
/// [`super::identity::require_entry`].
///
/// Unmeasured: the operation on an area that the service made. Only `SYSTEM` and holders of
/// a privilege can give a folder that owner, so the tests use another owner.
///
/// # Errors
/// `Mismatch` for another owner or rule; `Dir` with `NotFound`, `LinkRefused`,
/// `KindMismatch`, `PathForm`, `NameRefused`, `StorageUnsupported` or `Busy`, and with
/// `System` when the caller may not open the folder, as without an entry; `NoMark`;
/// `Identity` or `System`.
pub fn open_area(path: &Path, mark: &Principal) -> Result<Dir, AccessError> {
    open_ruled(path, &AccessPolicy::loop_area(mark.clone())?)
}

fn open_ruled(path: &Path, policy: &AccessPolicy) -> Result<Dir, AccessError> {
    let folder = open_below_closed(path)?;
    verify_exact(folder.as_handle(), policy)?;
    Ok(folder)
}

/// Read the owner and the rule of a held object as a value to compare or to restate.
///
/// The value holds for the moment of the call.
///
/// # Errors
/// `System` when the rule cannot be read.
pub fn observed(object: BorrowedHandle<'_>) -> Result<ObservedRule, AccessError> {
    let operation = "access::observed";
    let rule = HeldRule::read(operation, object)?;
    Ok(ObservedRule {
        directory: is_directory(operation, object)?,
        protected: rule.protected(),
        owner: rule.owner,
        aces: rule.aces,
    })
}

/// Check that only trusted principals can replace a held object.
///
/// Replacing covers writing, deleting, taking ownership and changing the rule, and
/// for a directory also removing children. The caller checks each ancestor by its
/// own handle. The trusted set is the caller's decision and has no default; the
/// owner must belong to it, because the owner can change the rule. An entry that limits
/// the owner's rights is not credited.
///
/// For a directory, creating files counts as writing, because the same right turns
/// an empty directory into a link. Creating subdirectories alone does not count:
/// Windows grants it to every account on a drive root. Denying entries are ignored,
/// and an entry type that this module does not interpret counts as untrusted, so
/// the check errs towards refusal. Entries that only pass to children are judged at
/// the child.
///
/// # Errors
/// `UntrustedReplacer`, or `System` when the rule cannot be read.
pub fn verify_only_trusted_can_replace(
    object: BorrowedHandle<'_>,
    trusted: &[Principal],
) -> Result<(), AccessError> {
    let operation = "access::verify_only_trusted_can_replace";
    let directory = is_directory(operation, object)?;
    let rule = HeldRule::read(operation, object)?;
    untrusted_replacer(&rule, directory, trusted).map_or(Ok(()), |found| {
        Err(AccessError::UntrustedReplacer { found })
    })
}

/// Describe the first way in which someone outside `trusted` can replace an object.
fn untrusted_replacer(rule: &HeldRule, directory: bool, trusted: &[Principal]) -> Option<String> {
    untrusted_holder(
        rule,
        trusted,
        replacing(directory),
        Ace::applies_here,
        |principal| trusted.contains(principal),
    )
}

/// The rights that let a principal replace a directory or a file.
const fn replacing(directory: bool) -> u32 {
    FILE_WRITE_DATA
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
        | if directory {
            FILE_DELETE_CHILD
        } else {
            FILE_APPEND_DATA
        }
}

/// Describe the first way in which someone else holds one of the `counted` rights.
///
/// The owner must be in `trusted`, and an absent list admits everyone. Of the entries
/// that `applies` selects, denying ones are ignored, and one of a type that this module
/// does not interpret counts as untrusted. `trusts` judges the principals of the others.
fn untrusted_holder(
    rule: &HeldRule,
    trusted: &[Principal],
    counted: u32,
    applies: impl Fn(&Ace) -> bool,
    trusts: impl Fn(&Principal) -> bool,
) -> Option<String> {
    let name = |principal| host_role(principal).unwrap_or("an unlisted principal");
    if !trusted.contains(&rule.owner) {
        return Some(format!("owned by {}", name(&rule.owner)));
    }
    let Some(aces) = &rule.aces else {
        return Some("no list, which allows everyone everything".to_owned());
    };
    aces.iter()
        .filter(|ace| applies(ace) && ace.kind() != ACCESS_DENIED_ACE_TYPE)
        .find(|ace| {
            ace.principal
                .as_ref()
                .is_none_or(|principal| ace.mask() & counted != 0 && !trusts(principal))
        })
        .map(|ace| {
            ace.principal.as_ref().map_or_else(
                || format!("entry of type {}", ace.kind()),
                |principal| format!("{} {}", name(principal), Rights::text(ace.mask())),
            )
        })
}

/// Check that only trusted principals can read a held object.
///
/// Reading covers the content or the listing, extended attributes, and changing the rule
/// or the owner, because either gives the right to read. Executing alone does not count.
/// Inherited entries are allowed. The trusted set has no default, and the owner must
/// belong to it. For a directory the check covers its listing; each child has its own
/// rule.
///
/// The check says nothing about writers; [`verify_only_trusted_can_replace`] does.
/// Denying entries are ignored, an entry type that this module does not interpret counts
/// as untrusted, and so does a stand-in for the creator or the owner on the object itself,
/// even if the caller lists it.
///
/// # Errors
/// `UntrustedReader` with the first other reader, or `System` when the rule cannot be
/// read.
pub fn verify_only_trusted_can_read(
    object: BorrowedHandle<'_>,
    trusted: &[Principal],
) -> Result<(), AccessError> {
    let rule = HeldRule::read("access::verify_only_trusted_can_read", object)?;
    untrusted_reader(&rule, trusted)
        .map_or(Ok(()), |found| Err(AccessError::UntrustedReader { found }))
}

/// Describe the first way in which someone outside `trusted` can read an object.
fn untrusted_reader(rule: &HeldRule, trusted: &[Principal]) -> Option<String> {
    let reading =
        FILE_READ_DATA | FILE_READ_EA | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_READ;
    untrusted_holder(rule, trusted, reading, Ace::applies_here, |principal| {
        trusted.contains(principal) && stand_in(principal).is_none()
    })
}

/// Check that a held directory gives nobody outside the trusted set the right to replace
/// a new child of the kind.
///
/// The check judges the entries that the host passes on to such a child, including those
/// that have no effect on the directory itself. Replacing means what it means in
/// [`verify_only_trusted_can_replace`], and the owner of the directory must be trusted.
/// Nothing is said about readers, about children that exist, or about what a new
/// directory passes on in turn: the caller judges that directory by its own handle.
///
/// The right to remove children is a right on the directory, and a child that someone
/// else creates belongs to its creator. [`verify_only_trusted_can_replace`] on the
/// directory covers both for files; it does not count creating subdirectories.
///
/// The stand-in for the creator is trusted only if the trusted principals alone can
/// create children of the kind here. The stand-ins for the creator's group and for the
/// owner's rights are never trusted. Denying entries and entry types that this module
/// does not interpret are treated as in [`verify_only_trusted_can_read`].
///
/// # Errors
/// `UntrustedReplacer`, also for a directory without a list; `NothingInherited` when no
/// entry reaches such a child, because the default rule of the creating token would then
/// apply, which nobody judged; `Dir(KindMismatch)` for a file; `System` when the rule
/// cannot be read.
pub fn verify_only_trusted_inherit(
    directory: BorrowedHandle<'_>,
    children: Kind,
    trusted: &[Principal],
) -> Result<(), AccessError> {
    let operation = "access::verify_only_trusted_inherit";
    if !is_directory(operation, directory)? {
        return Err(DirError::KindMismatch.into());
    }
    let rule = HeldRule::read(operation, directory)?;
    if let Some(found) = untrusted_heir(&rule, children, trusted) {
        return Err(AccessError::UntrustedReplacer { found });
    }
    if rule.passes_to(children) {
        Ok(())
    } else {
        Err(AccessError::NothingInherited)
    }
}

/// Describe the first way in which a passed entry lets someone outside `trusted` replace
/// a new child.
fn untrusted_heir(rule: &HeldRule, children: Kind, trusted: &[Principal]) -> Option<String> {
    const CREATOR_OWNER: u32 = SECURITY_CREATOR_OWNER_RID.cast_unsigned();
    let directory = children == Kind::Directory;
    let creating = WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
        | if directory {
            FILE_ADD_SUBDIRECTORY
        } else {
            FILE_ADD_FILE
        };
    let ordinary =
        |principal: &Principal| trusted.contains(principal) && stand_in(principal).is_none();
    let trusted_creators =
        untrusted_holder(rule, trusted, creating, Ace::applies_here, ordinary).is_none();
    untrusted_holder(
        rule,
        trusted,
        replacing(directory),
        |ace| ace.passes_to(children),
        |principal| {
            ordinary(principal) || (stand_in(principal) == Some(CREATOR_OWNER) && trusted_creators)
        },
    )
}

/// Whether the rule gives one of the principals the complete right in a single entry.
///
/// For a program whose rule the owner may not change, the caller asks for
/// [`Rights::Read`], which covers reading and executing, and names the host's group of all
/// containers. Reading alone does not suffice then.
///
/// `true` proves the entry, not the access of a particular token. The answer is never too
/// favourable: a denying entry of any principal makes it `false`, and so do an entry type
/// that this module does not interpret and an absent list. Generic rights, entries that
/// only pass to children, and stand-ins for a creator or an owner do not count.
/// Unmeasured: what a container may do with an object that has no list.
///
/// # Errors
/// `Dir(KindMismatch)` for a right that the object's kind lacks; `System` when the rule
/// cannot be read.
pub fn grants(
    object: BorrowedHandle<'_>,
    rights: Rights,
    principals: &[Principal],
) -> Result<bool, AccessError> {
    let operation = "access::grants";
    if rights.directory_only() && !is_directory(operation, object)? {
        return Err(DirError::KindMismatch.into());
    }
    Ok(gives(
        &HeldRule::read(operation, object)?,
        rights.mask(),
        principals,
    ))
}

fn gives(rule: &HeldRule, wanted: u32, principals: &[Principal]) -> bool {
    let Some(aces) = &rule.aces else {
        return false;
    };
    aces.iter().all(|ace| ace.kind() == ACCESS_ALLOWED_ACE_TYPE)
        && aces.iter().any(|ace| {
            ace.applies_here()
                && ace.mask() & wanted == wanted
                && ace.principal.as_ref().is_some_and(|principal| {
                    principals.contains(principal) && stand_in(principal).is_none()
                })
        })
}

/// Add one allowing entry to a held object. The handle needs
/// [`super::dir::Access::Manage`]; other entries stay as they are.
///
/// An object whose rule was exact fails [`verify_exact`] until the withdrawal. An
/// equal entry that was there before, also one that a [`Reach::Subtree`] rule passed
/// on without the host's inheritance mark, refuses the grant and stays: the host does
/// not store it twice, and the two holders could not withdraw it separately. An entry
/// for the same principal with other rights, another reach or the inheritance mark
/// stays separate.
/// Existing children gain nothing, even with [`Reach::Subtree`]. An entry that
/// denies the same principal still takes precedence.
///
/// Reading and writing the list are two steps: callers serialize changes to one
/// object, or a concurrent change is lost. The caller keeps the object open until
/// the withdrawal, because its identity can be reused after deletion.
///
/// # Errors
/// `System` when the rule cannot be read or changed, when the object has no list
/// at all, or when the list differs after the change; no entry of this grant is left
/// then. `GrantUnsettled` when that could not be shown and the entry may be present.
/// `EntryPresent` when the object already carries an equal entry; nothing changes then.
/// `Dir(KindMismatch)` for a right that the object's kind lacks.
pub fn grant(object: BorrowedHandle<'_>, entry: AccessEntry) -> Result<Grant, AccessError> {
    let operation = "access::grant";
    let ace = entry.ace(operation, is_directory(operation, object)?)?;
    let mark = Grant {
        object: dir::identity(object)?,
        entry,
    };
    let before = HeldRule::read(operation, object)?;
    // A first entry on an object without a list would lock everyone else out.
    let Some(mut aces) = before.aces.clone() else {
        return Err(SystemError::new(
            operation,
            io::Error::other("the object has no access list to extend"),
        )
        .into());
    };
    if aces.contains(&ace) {
        return Err(AccessError::EntryPresent);
    }
    // Windows evaluates in order and expects explicit entries before inherited ones.
    let place = aces
        .iter()
        .position(|other| other.has(INHERITED_ACE))
        .unwrap_or(aces.len());
    aces.insert(place, ace);
    match replace_aces(operation, object, &before, &aces) {
        Ok(()) => Ok(mark),
        Err(cause) => Err(undo_grant(object, &mark, &before, cause)),
    }
}

/// Remove what a failed grant may have written and return the error to report.
///
/// Only the grant's own entry is removed. Writing the earlier list back would also
/// undo a change that another process made meanwhile.
fn undo_grant(
    object: BorrowedHandle<'_>,
    mark: &Grant,
    before: &HeldRule,
    cause: SystemError,
) -> AccessError {
    let undone = match HeldRule::read("access::undo_grant", object) {
        Ok(found) if found.aces == before.aces => Ok(()),
        Ok(_) => revoke(object, mark),
        Err(error) => Err(error.into()),
    };
    match undone {
        Ok(()) => cause.into(),
        Err(source) => AccessError::GrantUnsettled {
            cause,
            source: Box::new(source),
        },
    }
}

/// Withdraw one grant from the object that received it.
///
/// Handles that were opened under the grant stay open: withdrawal stops new opens.
/// Objects that were created under a [`Reach::Subtree`] grant keep the entry they
/// inherited, and an equal [`grant`] on such an object is then refused with
/// `EntryPresent`, unless the host marked the entry as inherited. [`apply`] removes the
/// entry by replacing the object's complete rule. The handle and the serialization
/// follow [`grant`].
///
/// # Errors
/// `GrantAbsent` when the object or its entry differs from the mark; `System`,
/// after which the entry may be present.
pub fn revoke(object: BorrowedHandle<'_>, grant: &Grant) -> Result<(), AccessError> {
    let operation = "access::revoke";
    if dir::identity(object)? != grant.object {
        return Err(AccessError::GrantAbsent);
    }
    let ace = grant
        .entry
        .ace(operation, is_directory(operation, object)?)?;
    let before = HeldRule::read(operation, object)?;
    let mut aces = before.aces.clone().ok_or(AccessError::GrantAbsent)?;
    let place = aces
        .iter()
        .rposition(|other| *other == ace)
        .ok_or(AccessError::GrantAbsent)?;
    aces.remove(place);
    Ok(replace_aces(operation, object, &before, &aces)?)
}

/// Remove every own entry that allows one principal something on a held object, and
/// return how many there were.
///
/// This serves a caller that has no [`Grant`], because the process that placed the
/// entries is gone. It takes entries of any rights and reach, also those that were there
/// before a grant, so the principal must be one that only grants name, such as that of a
/// finished run. For every other principal [`revoke`] is the operation. Entries of others
/// stay in their order.
///
/// `Ok` proves that the rule names the principal in no entry. A repeated call returns
/// zero and writes nothing. Children are not touched: each is held and cleaned by itself.
/// An entry that a [`Reach::Subtree`] rule passed on counts as the child's own if the
/// directory's list carries no auto-inheritance mark. Below a directory with that mark,
/// which another tool can set, the host marks the entry as inherited: it stays on the
/// child even after the directory is cleaned, and [`apply`] with the child's complete rule
/// removes it. Open handles stay open, and what the principal can do as the owner or
/// through a group is not covered.
///
/// The handle needs [`super::dir::Access::Manage`], which
/// [`super::handle::HandleRights::exactly`] tells for a handle of unknown origin. The
/// serialization follows [`grant`].
///
/// # Errors
/// `NotWithdrawable` for an object without a list, for an entry type that this module
/// does not interpret, and for an entry that denies the principal something, because its
/// removal could open the object; nothing changes then. `EntryInherited` when the own
/// entries are gone but inherited ones remain; repeating the call does not remove those.
/// `System`, after which the entries may be present; the call can be repeated.
pub fn revoke_principal(
    object: BorrowedHandle<'_>,
    principal: &Principal,
) -> Result<usize, AccessError> {
    let operation = "access::revoke_principal";
    let before = HeldRule::read(operation, object)?;
    let (own, kept) =
        split_own(&before, principal).map_err(|found| AccessError::NotWithdrawable { found })?;
    if !own.is_empty() {
        replace_aces(operation, object, &before, &kept)?;
    }
    let inherited = kept
        .iter()
        .filter(|ace| ace.principal.as_ref() == Some(principal))
        .map(|ace| Rights::text(ace.mask()))
        .collect::<Vec<_>>();
    if inherited.is_empty() {
        Ok(own.len())
    } else {
        Err(AccessError::EntryInherited {
            found: inherited.join(", "),
            removed: own.len(),
        })
    }
}

/// Split a rule into the principal's own entries and all others, or describe what keeps
/// the split from being complete.
fn split_own(rule: &HeldRule, principal: &Principal) -> Result<(Vec<Ace>, Vec<Ace>), String> {
    let aces = rule
        .aces
        .as_ref()
        .ok_or("no list, which allows everyone everything")?;
    for ace in aces {
        match &ace.principal {
            None => return Err(format!("entry of type {}", ace.kind())),
            Some(named) if named == principal && ace.kind() == ACCESS_DENIED_ACE_TYPE => {
                return Err(format!("{} denied", Rights::text(ace.mask())));
            }
            Some(_) => {}
        }
    }
    Ok(aces
        .iter()
        .cloned()
        .partition(|ace| ace.principal.as_ref() == Some(principal) && !ace.has(INHERITED_ACE)))
}

#[cfg(test)]
mod tests {
    use super::{
        AccessEntry, AccessError, AccessPolicy, Ace, HeldRule, Reach, Rights, apply,
        create_dir_with, create_new_inheriting, create_new_with, detail, gives, grant, grants,
        observed, open_area, open_ruled, passed_on, replace_aces, revoke, revoke_principal,
        set_descriptor, split_own, stand_in, undo_grant, untrusted_heir, untrusted_reader,
        untrusted_replacer, verify_exact, verify_inherits_area, verify_only_trusted_can_read,
        verify_only_trusted_can_replace, verify_only_trusted_inherit,
    };
    use crate::platform::SystemError;
    use crate::platform::confine::{
        Confinement, Network, ensure_profile, remove_profile, start_confined,
    };
    use crate::platform::dir::links::{junction, turn_into_junction};
    use crate::platform::dir::{
        Access, Dir, DirError, Disposition, Kind, OpenRequest, identity, open_component,
    };
    use crate::platform::ffi::{SecurityDescriptor, Sid};
    use crate::platform::handle::handle_rights;
    use crate::platform::identity::{Principal, Role};
    use crate::platform::publish::{move_between, stage};
    use crate::platform::unit::{Limits, Priority, StartRecord, Stream, Wait};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{ERROR_CANT_RESOLVE_FILENAME, GENERIC_ALL, GENERIC_READ};
    use windows_sys::Win32::Security::{
        ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        INHERITED_ACE, OBJECT_INHERIT_ACE, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED,
        WELL_KNOWN_SID_TYPE, WinAuthenticatedUserSid, WinBuiltinAnyPackageSid, WinCreatorGroupSid,
        WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };

    fn me() -> Principal {
        Principal::current().expect("current principal")
    }

    fn system() -> Principal {
        Principal::system().expect("system")
    }

    fn administrators() -> Principal {
        Principal::administrators().expect("administrators")
    }

    /// A principal that no process of the test holds. Deriving it creates nothing.
    fn worker(run: &str) -> Principal {
        Principal::for_role("alpha", Role::Run(run)).expect("worker")
    }

    /// The directory handle comes second, so it closes before the removal.
    fn place() -> (tempfile::TempDir, Dir) {
        let root = tempfile::tempdir().expect("directory");
        let dir = Dir::open_root(root.path()).expect("held directory");
        (root, dir)
    }

    /// A new file under `policy`, open for managing its rule.
    fn managed(dir: &Dir, name: &str, policy: &AccessPolicy) -> File {
        drop(create_new_with(dir, OsStr::new(name), policy).expect("file"));
        dir.open_file(Path::new(name), Access::Manage)
            .expect("managed file")
    }

    fn allowing(flags: u32, mask: u32, principal: &Principal) -> Ace {
        Ace::new("probe", ACCESS_ALLOWED_ACE_TYPE, flags, mask, principal).expect("entry")
    }

    fn denying(principal: &Principal) -> Ace {
        let mask = Rights::Read.mask();
        Ace::new("probe", ACCESS_DENIED_ACE_TYPE, 0, mask, principal).expect("entry")
    }

    fn held(owner: Principal, aces: Vec<Ace>) -> HeldRule {
        HeldRule {
            owner,
            control: SE_DACL_PROTECTED,
            revision: ACL_REVISION,
            aces: Some(aces),
        }
    }

    fn entry(principal: Principal, rights: Rights, reach: Reach) -> AccessEntry {
        AccessEntry {
            principal,
            rights,
            reach,
        }
    }

    fn known(kind: WELL_KNOWN_SID_TYPE) -> Principal {
        Principal::from_sid(Sid::well_known("probe", kind).expect("well-known identity"))
    }

    /// An entry of type 9, which this module does not interpret, that applies as
    /// `flags` say.
    fn uninterpreted(flags: u32) -> Ace {
        let mut ace = allowing(flags, Rights::Read.mask(), &system());
        ace.words[0] |= 9;
        ace.principal = None;
        ace
    }

    /// Replace the list of a new directory below `dir` by `aces`.
    fn directory_with(dir: &Dir, name: &str, aces: &[Ace]) -> Dir {
        let policy = AccessPolicy::owner_only(me());
        drop(create_dir_with(dir, OsStr::new(name), &policy).expect("directory"));
        let managed = dir
            .open_dir(Path::new(name), Access::Manage)
            .expect("managed directory");
        let before = HeldRule::read("probe", managed.as_handle()).expect("rule");
        replace_aces("probe", managed.as_handle(), &before, aces).expect("replaced");
        drop(managed);
        dir.open_dir(Path::new(name), Access::Write)
            .expect("directory for new entries")
    }

    /// Everything that the host passes on to files and directories.
    const BELOW: u32 = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;

    /// ´test:unit:created-objects-carry-exactly-the-named-rule´
    #[test]
    fn created_objects_carry_exactly_the_named_rule() {
        let (_root, dir) = place();
        let policies = [
            AccessPolicy::owner_only(me()),
            AccessPolicy::owner_and_readers(me(), worker("one")),
            AccessPolicy::public_read(me(), [worker("one"), system()]),
            AccessPolicy::traverse(me(), worker("one")),
            AccessPolicy::drop_box(me(), worker("one")),
            AccessPolicy::shared_folder(me(), worker("one")),
            AccessPolicy::owner_and_writer(me(), worker("one")),
        ];
        for (index, policy) in policies.iter().enumerate() {
            let name = format!("directory-{index}");
            let made = create_dir_with(&dir, OsStr::new(&name), policy).expect("directory");
            for (other, unlike) in policies.iter().enumerate() {
                let verdict = verify_exact(made.as_handle(), unlike);
                assert_eq!(verdict.is_ok(), index == other, "{index} against {other}");
            }
        }
        for (index, policy) in policies[..3].iter().enumerate() {
            let name = format!("file-{index}");
            let mut made = create_new_with(&dir, OsStr::new(&name), policy).expect("file");
            made.write_all(b"text").expect("write");
            made.rewind().expect("rewind");
            let mut text = String::new();
            made.read_to_string(&mut text).expect("read");
            assert_eq!(text, "text");
            verify_exact(made.as_handle(), policy).expect("exact rule");
        }
    }

    /// ´test:unit:creation-refuses-a-taken-name-and-keeps-its-rule´
    #[test]
    fn creation_refuses_a_taken_name_and_keeps_its_rule() {
        let (_root, dir) = place();
        let first = AccessPolicy::owner_only(me());
        let second = AccessPolicy::owner_and_readers(me(), worker("one"));
        let name = OsStr::new("taken");
        let made = create_new_with(&dir, name, &first).expect("file");
        assert!(matches!(
            create_new_with(&dir, name, &second),
            Err(AccessError::Dir(DirError::AlreadyExists))
        ));
        verify_exact(made.as_handle(), &first).expect("first rule");
    }

    /// ´test:unit:directory-rights-are-refused-on-files´
    #[test]
    fn directory_rights_are_refused_on_files() {
        let (root, dir) = place();
        for policy in [
            AccessPolicy::traverse(me(), worker("one")),
            AccessPolicy::drop_box(me(), worker("one")),
            AccessPolicy::shared_folder(me(), worker("one")),
        ] {
            assert!(matches!(
                create_new_with(&dir, OsStr::new("file"), &policy),
                Err(AccessError::Dir(DirError::KindMismatch))
            ));
        }
        assert!(!root.path().join("file").exists());
    }

    /// ´test:unit:ordinary-files-fail-the-exact-comparison´
    #[test]
    fn ordinary_files_fail_the_exact_comparison() {
        let file = tempfile::NamedTempFile::new().expect("file");
        let error = verify_exact(file.as_file().as_handle(), &AccessPolicy::owner_only(me()))
            .expect_err("inherited rule");
        let AccessError::Mismatch { expected, found } = error else {
            panic!("another error: {error}");
        };
        assert_eq!(expected, "owned by owner, protected, [owner full]");
        assert!(found.contains("unprotected"), "{found}");
        assert!(!found.contains("S-1-"), "{found}");
    }

    /// ´test:unit:installer-is-named-by-its-role´
    #[test]
    fn installer_is_named_by_its_role() {
        let installer = Principal::installer().expect("installer");
        let entry = allowing(0, Rights::Full.mask(), &installer);
        let found = untrusted_replacer(&held(me(), vec![entry.clone()]), false, &[me()]);
        assert_eq!(found.as_deref(), Some("installer full"));
        assert!(untrusted_replacer(&held(me(), vec![entry]), false, &[me(), installer]).is_none());
    }

    /// ´test:unit:subtree-rules-reach-only-later-children´
    #[test]
    fn subtree_rules_reach_only_later_children() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let name = OsStr::new("tree");
        drop(create_dir_with(&dir, name, &policy).expect("directory"));
        let tree = root.path().join("tree");
        std::fs::write(tree.join("before"), b"").expect("earlier file");
        let rule = |file: &str| {
            let file = File::open(tree.join(file)).expect("file");
            HeldRule::read("probe", file.as_handle()).expect("rule")
        };
        let before = rule("before");

        let managed = dir
            .open_dir(Path::new("tree"), Access::Manage)
            .expect("managed directory");
        let wider = policy.for_subtree();
        apply(managed.as_handle(), &wider).expect("applied");
        verify_exact(managed.as_handle(), &wider).expect("wider rule");
        drop(managed);
        std::fs::write(tree.join("after"), b"").expect("later file");

        assert_eq!(rule("before"), before);
        // The parent's list has no auto-inheritance mark, so the host sets none here.
        let passed = [
            allowing(0, Rights::Full.mask(), &me()),
            allowing(0, Rights::Read.mask(), &worker("one")),
        ];
        assert!(!before.aces.expect("list").contains(&passed[1]));
        let after = rule("after");
        assert!(!after.protected());
        assert_eq!(after.aces.expect("list"), passed);
    }

    /// ´test:unit:a-repeated-reader-counts-once´
    #[test]
    fn a_repeated_reader_counts_once() {
        let (_root, dir) = place();
        let policy = AccessPolicy::public_read(me(), [worker("one"), worker("one")]);
        assert_eq!(policy, AccessPolicy::owner_and_readers(me(), worker("one")));
        create_new_with(&dir, OsStr::new("file"), &policy).expect("exact rule");
    }

    /// ´test:unit:deposit-rights-never-pass-to-files´
    #[test]
    fn deposit_rights_never_pass_to_files() {
        let policy = AccessPolicy::drop_box(me(), worker("one")).for_subtree();
        let aces = policy.aces("probe", true).expect("entries");
        assert!(aces[0].has(OBJECT_INHERIT_ACE));
        assert!(aces[1].has(CONTAINER_INHERIT_ACE));
        assert!(!aces[1].has(OBJECT_INHERIT_ACE));
        assert_eq!(Rights::Deposit.mask() & FILE_DELETE_CHILD, 0);
    }

    /// ´test:unit:applying-replaces-the-complete-rule´
    #[test]
    fn applying_replaces_the_complete_rule() {
        let (_root, dir) = place();
        let old = AccessPolicy::public_read(me(), [worker("one"), worker("two")]);
        let new = AccessPolicy::owner_only(me());
        let file = managed(&dir, "file", &old);
        apply(file.as_handle(), &new).expect("applied");
        verify_exact(file.as_handle(), &new).expect("new rule");
        assert!(verify_exact(file.as_handle(), &old).is_err());

        let reader = dir
            .open_file(Path::new("file"), Access::Read)
            .expect("reader");
        assert!(matches!(
            apply(reader.as_handle(), &old),
            Err(AccessError::System(_))
        ));
        verify_exact(file.as_handle(), &new).expect("unchanged rule");
    }

    /// ´test:unit:one-denying-entry-breaks-the-exact-comparison´
    #[test]
    fn one_denying_entry_breaks_the_exact_comparison() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_only(me());
        let file = managed(&dir, "file", &policy);
        let before = HeldRule::read("probe", file.as_handle()).expect("rule");
        let mut aces = before.aces.clone().expect("list");
        aces.insert(0, denying(&worker("one")));
        replace_aces("probe", file.as_handle(), &before, &aces).expect("replaced");
        let error = verify_exact(file.as_handle(), &policy).expect_err("denying entry");
        assert!(error.to_string().contains("denied"), "{error}");
    }

    /// ´test:unit:an-absent-list-is-never-an-exact-rule´
    #[test]
    #[allow(unsafe_code)]
    fn an_absent_list_is_never_an_exact_rule() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_only(me());
        let file = managed(&dir, "file", &policy);
        let open =
            SecurityDescriptor::from_sddl("probe", "D:NO_ACCESS_CONTROL").expect("descriptor");
        // SAFETY: the host built the descriptor, and `open` keeps it alive.
        unsafe {
            set_descriptor(
                "probe",
                file.as_handle(),
                DACL_SECURITY_INFORMATION,
                open.as_ptr(),
            )
        }
        .expect("list removed");
        assert!(matches!(
            verify_exact(file.as_handle(), &policy),
            Err(AccessError::Mismatch { .. })
        ));
        assert!(matches!(
            verify_only_trusted_can_replace(file.as_handle(), &[me()]),
            Err(AccessError::UntrustedReplacer { .. })
        ));
        let entry = entry(worker("one"), Rights::Read, Reach::Object);
        assert!(grant(file.as_handle(), entry).is_err());
    }

    /// ´test:unit:entry-comparison-counts-and-ignores-order´
    #[test]
    fn entry_comparison_counts_and_ignores_order() {
        let one = allowing(0, Rights::Read.mask(), &system());
        let two = allowing(0, Rights::Read.mask(), &administrators());
        let same = super::same_entries;
        assert!(same(
            &[one.clone(), two.clone()],
            &[two.clone(), one.clone()]
        ));
        assert!(!same(
            &[one.clone(), one.clone(), two.clone()],
            &[one.clone(), two.clone(), two.clone()]
        ));
        assert!(!same(std::slice::from_ref(&one), &[one.clone(), two]));
        let inherited = allowing(INHERITED_ACE, Rights::Read.mask(), &system());
        assert!(!same(&[one], &[inherited]));
    }

    /// ´test:unit:replacement-check-names-untrusted-writers´
    #[test]
    fn replacement_check_names_untrusted_writers() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), administrators());
        let file = managed(&dir, "file", &policy);
        let check =
            |trusted: &[Principal]| verify_only_trusted_can_replace(file.as_handle(), trusted);
        check(&[me()]).expect("a reader replaces nothing");
        assert!(matches!(
            check(&[administrators()]),
            Err(AccessError::UntrustedReplacer { .. })
        ));

        let writer = entry(administrators(), Rights::Modify, Reach::Object);
        let mark = grant(file.as_handle(), writer).expect("grant");
        let error = check(&[me()]).expect_err("untrusted writer");
        assert_eq!(
            error.to_string(),
            "untrusted-replacer: administrators modify"
        );
        check(&[me(), administrators()]).expect("trusted writer");
        revoke(file.as_handle(), &mark).expect("withdrawn");
        check(&[me()]).expect("writer is gone");
    }

    /// ´test:unit:replacement-check-separates-object-from-children´
    #[test]
    fn replacement_check_separates_object_from_children() {
        let trusted = [system()];
        let other = administrators();
        let verdict = |ace: Ace, directory| {
            untrusted_replacer(&held(system(), vec![ace]), directory, &trusted)
        };
        let full = Rights::Full.mask();
        assert!(verdict(allowing(0, full, &other), true).is_some());
        assert!(verdict(allowing(INHERIT_ONLY_ACE, full, &other), true).is_none());
        assert!(verdict(allowing(INHERITED_ACE, full, &other), true).is_some());
        assert!(verdict(allowing(0, FILE_DELETE_CHILD, &other), true).is_some());
        assert!(verdict(allowing(0, Rights::Deposit.mask(), &other), true).is_some());
        // The same bit appends to a file and creates a directory's subdirectory.
        assert!(verdict(allowing(0, FILE_ADD_SUBDIRECTORY, &other), true).is_none());
        assert!(verdict(allowing(0, FILE_ADD_SUBDIRECTORY, &other), false).is_some());
        assert!(verdict(denying(&other), false).is_none());

        // A conditional allowing entry has type 9 and is not interpreted.
        let mut conditional = allowing(0, Rights::Read.mask(), &system());
        conditional.words[0] |= 9;
        conditional.principal = None;
        assert_eq!(
            verdict(conditional, false).as_deref(),
            Some("entry of type 9")
        );
    }

    /// ´test:unit:grants-return-the-rule-they-found´
    #[test]
    fn grants_return_the_rule_they_found() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let file = managed(&dir, "file", &policy);
        // The first grant names a principal of the rule, whose own entry must stay.
        let first = entry(worker("one"), Rights::Modify, Reach::Object);
        let second = entry(worker("two"), Rights::Modify, Reach::Object);
        let first = grant(file.as_handle(), first).expect("first grant");
        let second = grant(file.as_handle(), second).expect("second grant");
        assert!(verify_exact(file.as_handle(), &policy).is_err());
        revoke(file.as_handle(), &first).expect("first withdrawn");
        revoke(file.as_handle(), &second).expect("second withdrawn");
        verify_exact(file.as_handle(), &policy).expect("original rule");
        assert!(matches!(
            revoke(file.as_handle(), &second),
            Err(AccessError::GrantAbsent)
        ));
    }

    /// ´test:unit:grants-refuse-an-entry-that-is-present´
    #[test]
    fn grants_refuse_an_entry_that_is_present() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let file = managed(&dir, "file", &policy);
        let reading = |run| entry(worker(run), Rights::Read, Reach::Object);
        let refused = |run| {
            matches!(
                grant(file.as_handle(), reading(run)),
                Err(AccessError::EntryPresent)
            )
        };
        assert!(refused("one"));
        verify_exact(file.as_handle(), &policy).expect("unchanged rule");

        let mark = grant(file.as_handle(), reading("two")).expect("grant");
        assert!(refused("two"));
        revoke(file.as_handle(), &mark).expect("the first grant is still there");
        verify_exact(file.as_handle(), &policy).expect("original rule");

        // The reason for the refusal: the host drops the second of two equal entries.
        let before = HeldRule::read("probe", file.as_handle()).expect("rule");
        let mut aces = before.aces.clone().expect("list");
        aces.push(allowing(0, Rights::Read.mask(), &worker("one")));
        assert!(replace_aces("probe", file.as_handle(), &before, &aces).is_err());
        verify_exact(file.as_handle(), &policy).expect("one entry");
    }

    /// ´test:unit:withdrawn-subtree-grants-leave-an-entry-that-refuses-the-next´
    #[test]
    fn withdrawn_subtree_grants_leave_an_entry_that_refuses_the_next() {
        let (root, dir) = place();
        // The rule above fixes that the ordinary folder has no auto-inheritance mark.
        let above = AccessPolicy::owner_only(me()).for_subtree();
        drop(create_dir_with(&dir, OsStr::new("above"), &above).expect("directory"));
        std::fs::create_dir(root.path().join(r"above\folder")).expect("ordinary folder");
        let managed = |path: &str| {
            dir.open_dir(Path::new(path), Access::Manage)
                .expect("managed directory")
        };
        let folder = managed(r"above\folder");
        let wanted = || entry(worker("one"), Rights::Modify, Reach::Subtree);
        let mark = grant(folder.as_handle(), wanted()).expect("grant");
        std::fs::create_dir(root.path().join(r"above\folder\out")).expect("child");
        revoke(folder.as_handle(), &mark).expect("withdrawn");

        let child = managed(r"above\folder\out");
        assert!(matches!(
            grant(child.as_handle(), wanted()),
            Err(AccessError::EntryPresent)
        ));
        let mark = grant(folder.as_handle(), wanted()).expect("the folder itself is free");
        revoke(folder.as_handle(), &mark).expect("withdrawn again");

        apply(child.as_handle(), &above).expect("complete rule replaced");
        let mark = grant(child.as_handle(), wanted()).expect("grant after the replacement");
        revoke(child.as_handle(), &mark).expect("withdrawn from the child");
        verify_exact(child.as_handle(), &above).expect("replaced rule");
    }

    /// ´test:unit:failed-grant-is-removed-or-reported-as-unsettled´
    #[test]
    fn failed_grant_is_removed_or_reported_as_unsettled() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_only(me());
        let file = managed(&dir, "file", &policy);
        let before = HeldRule::read("probe", file.as_handle()).expect("rule");
        let cause = || SystemError::new("probe", std::io::ErrorKind::Other.into());

        let first = entry(worker("one"), Rights::Read, Reach::Object);
        let mark = grant(file.as_handle(), first).expect("written entry");
        // A handle without the right to change the rule cannot remove the entry.
        let reader = dir
            .open_file(Path::new("file"), Access::Read)
            .expect("reader");
        assert!(matches!(
            undo_grant(reader.as_handle(), &mark, &before, cause()),
            AccessError::GrantUnsettled { .. }
        ));
        assert!(verify_exact(file.as_handle(), &policy).is_err());

        for state in ["entry present", "nothing written"] {
            let error = undo_grant(file.as_handle(), &mark, &before, cause());
            assert!(matches!(error, AccessError::System(_)), "{state}");
            verify_exact(file.as_handle(), &policy).expect("earlier rule");
        }
    }

    /// ´test:unit:withdrawal-refuses-another-object´
    #[test]
    fn withdrawal_refuses_another_object() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let granted = managed(&dir, "granted", &AccessPolicy::owner_only(me()));
        let other = managed(&dir, "other", &policy);
        let entry = entry(worker("one"), Rights::Read, Reach::Object);
        let mark = grant(granted.as_handle(), entry).expect("grant");
        assert!(matches!(
            revoke(other.as_handle(), &mark),
            Err(AccessError::GrantAbsent)
        ));
        verify_exact(other.as_handle(), &policy).expect("equal entry stays");
        revoke(granted.as_handle(), &mark).expect("withdrawn");
    }

    /// ´test:unit:principal-withdrawal-takes-every-own-entry-and-no-other´
    #[test]
    fn principal_withdrawal_takes_every_own_entry_and_no_other() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("two")).for_subtree();
        drop(create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory"));
        let folder = dir
            .open_dir(Path::new("folder"), Access::Manage)
            .expect("managed directory");
        for (rights, reach) in [
            (Rights::Read, Reach::Object),
            (Rights::Modify, Reach::Subtree),
            (Rights::Populate, Reach::Below),
        ] {
            // The marks are lost, as after the end of the process that held them.
            let _lost =
                grant(folder.as_handle(), entry(worker("one"), rights, reach)).expect("grant");
        }
        // Another principal's denying entry stays in its place too.
        let before = HeldRule::read("probe", folder.as_handle()).expect("rule");
        let mut aces = before.aces.clone().expect("list");
        aces.insert(0, denying(&worker("three")));
        replace_aces("probe", folder.as_handle(), &before, &aces).expect("replaced");
        let others = aces
            .iter()
            .filter(|ace| ace.principal != Some(worker("one")))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(aces.len(), others.len() + 3);

        for expected in [3, 0] {
            let removed = revoke_principal(folder.as_handle(), &worker("one"));
            assert_eq!(removed.expect("withdrawn"), expected);
            let after = HeldRule::read("probe", folder.as_handle()).expect("rule");
            assert_eq!(after.aces.as_ref(), Some(&others));
            assert_eq!(after.protected(), before.protected());
        }
    }

    /// ´test:unit:principal-withdrawal-frees-a-child-of-a-subtree-grant´
    #[test]
    fn principal_withdrawal_frees_a_child_of_a_subtree_grant() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_only(me()).for_subtree();
        drop(create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory"));
        let folder = dir
            .open_dir(Path::new("folder"), Access::Manage)
            .expect("managed directory");
        let wanted = || entry(worker("one"), Rights::Modify, Reach::Subtree);
        let _lost = grant(folder.as_handle(), wanted()).expect("grant");
        std::fs::create_dir(root.path().join(r"folder\out")).expect("child");
        let child = dir
            .open_dir(Path::new(r"folder\out"), Access::Manage)
            .expect("managed child");

        for object in [&folder, &child] {
            let removed = revoke_principal(object.as_handle(), &worker("one"));
            assert_eq!(removed.expect("withdrawn"), 1);
        }
        let again = grant(child.as_handle(), wanted()).expect("the child is free");
        revoke(child.as_handle(), &again).expect("withdrawn");
    }

    /// ´test:unit:principal-withdrawal-needs-a-new-rule-below-an-auto-inheriting-folder´
    #[test]
    fn principal_withdrawal_needs_a_new_rule_below_an_auto_inheriting_folder() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_only(me()).for_subtree();
        drop(create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory"));
        let folder = dir
            .open_dir(Path::new("folder"), Access::Manage)
            .expect("managed directory");
        // Another tool set the host's auto-inheritance mark on the folder's list.
        let mut rule = HeldRule::read("probe", folder.as_handle()).expect("rule");
        rule.control |= SE_DACL_AUTO_INHERITED;
        let aces = rule.aces.clone().expect("list");
        replace_aces("probe", folder.as_handle(), &rule, &aces).expect("marked");
        let wanted = || entry(worker("one"), Rights::Modify, Reach::Subtree);
        let _lost = grant(folder.as_handle(), wanted()).expect("grant");
        std::fs::create_dir(root.path().join(r"folder\out")).expect("child");
        let child = dir
            .open_dir(Path::new(r"folder\out"), Access::Manage)
            .expect("managed child");

        let removed = revoke_principal(folder.as_handle(), &worker("one"));
        assert_eq!(removed.expect("the folder is clean"), 1);
        let after = HeldRule::read("probe", folder.as_handle()).expect("rule");
        assert_ne!(after.control & SE_DACL_AUTO_INHERITED, 0);
        // An equal own entry is stored beside the inherited one and leaves alone.
        let _lost = grant(child.as_handle(), wanted()).expect("separate entry");
        for expected in [1, 0] {
            assert!(matches!(
                revoke_principal(child.as_handle(), &worker("one")),
                Err(AccessError::EntryInherited { removed, .. }) if removed == expected
            ));
        }

        apply(child.as_handle(), &policy).expect("complete rule replaced");
        let removed = revoke_principal(child.as_handle(), &worker("one"));
        assert_eq!(removed.expect("the child is clean"), 0);
    }

    /// ´test:unit:principal-withdrawal-names-an-inherited-entry-and-keeps-it´
    #[test]
    fn principal_withdrawal_names_an_inherited_entry_and_keeps_it() {
        let (_root, dir) = place();
        let file = managed(&dir, "file", &AccessPolicy::owner_only(me()));
        let mut before = HeldRule::read("probe", file.as_handle()).expect("rule");
        // The list as the host's own inheritance leaves it.
        before.control = SE_DACL_AUTO_INHERITED;
        let kept = [
            allowing(0, Rights::Full.mask(), &me()),
            allowing(INHERITED_ACE, Rights::Read.mask(), &worker("one")),
        ];
        let own = allowing(0, Rights::Modify.mask(), &worker("one"));
        let aces = [kept[0].clone(), own, kept[1].clone()];
        replace_aces("probe", file.as_handle(), &before, &aces).expect("replaced");

        for expected in [1, 0] {
            let error = revoke_principal(file.as_handle(), &worker("one"))
                .expect_err("an inherited entry remains");
            let AccessError::EntryInherited { found, removed } = error else {
                panic!("another error: {error}");
            };
            assert_eq!((found.as_str(), removed), ("read", expected));
            let after = HeldRule::read("probe", file.as_handle()).expect("rule");
            assert_eq!(after.aces.as_deref(), Some(&kept[..]));
            assert!(!after.protected());
        }
    }

    /// ´test:unit:principal-withdrawal-refuses-rules-it-cannot-clear´
    #[test]
    #[allow(unsafe_code)]
    fn principal_withdrawal_refuses_rules_it_cannot_clear() {
        let (_root, dir) = place();
        let file = managed(&dir, "file", &AccessPolicy::owner_only(me()));
        let refused = || {
            let before = HeldRule::read("probe", file.as_handle()).expect("rule");
            let error = revoke_principal(file.as_handle(), &worker("one"))
                .expect_err("a rule that cannot be cleared");
            let after = HeldRule::read("probe", file.as_handle()).expect("rule");
            assert_eq!(after, before);
            let AccessError::NotWithdrawable { found } = error else {
                panic!("another error: {error}");
            };
            found
        };
        let before = HeldRule::read("probe", file.as_handle()).expect("rule");
        let read = allowing(0, Rights::Read.mask(), &worker("one"));
        let mut aces = before.aces.clone().expect("list");
        aces.insert(0, denying(&worker("one")));
        aces.push(read.clone());
        replace_aces("probe", file.as_handle(), &before, &aces).expect("replaced");
        assert_eq!(refused(), "read denied");

        let open =
            SecurityDescriptor::from_sddl("probe", "D:NO_ACCESS_CONTROL").expect("descriptor");
        // SAFETY: the host built the descriptor, and `open` keeps it alive.
        unsafe {
            set_descriptor(
                "probe",
                file.as_handle(),
                DACL_SECURITY_INFORMATION,
                open.as_ptr(),
            )
        }
        .expect("list removed");
        assert!(refused().contains("no list"));

        // The host refuses to store an incomplete entry, so this one stays in memory.
        let rule = held(me(), vec![read, uninterpreted(0)]);
        assert_eq!(
            split_own(&rule, &worker("one")).expect_err("unknown entry"),
            "entry of type 9"
        );
    }

    /// ´test:unit:principal-withdrawal-needs-a-managing-handle´
    #[test]
    fn principal_withdrawal_needs_a_managing_handle() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let file = managed(&dir, "file", &policy);
        let reader = dir
            .open_file(Path::new("file"), Access::Read)
            .expect("reader");
        let manages = |file: &File| {
            handle_rights(file.as_handle())
                .expect("rights")
                .exactly(Kind::File, Access::Manage)
        };
        assert!(!manages(&reader));
        assert!(matches!(
            revoke_principal(reader.as_handle(), &worker("one")),
            Err(AccessError::System(_))
        ));
        verify_exact(file.as_handle(), &policy).expect("unchanged rule");

        assert!(manages(&file));
        let removed = revoke_principal(file.as_handle(), &worker("one"));
        assert_eq!(removed.expect("withdrawn"), 1);
        verify_exact(file.as_handle(), &AccessPolicy::owner_only(me())).expect("the owner alone");
    }

    /// ´test:unit:grants-keep-inherited-entries´
    #[test]
    fn grants_keep_inherited_entries() {
        let (root, dir) = place();
        std::fs::write(root.path().join("file"), b"").expect("file");
        let file = dir
            .open_file(Path::new("file"), Access::Manage)
            .expect("managed file");
        let before = HeldRule::read("probe", file.as_handle()).expect("rule");
        let entry = entry(worker("one"), Rights::Read, Reach::Object);
        let mark = grant(file.as_handle(), entry).expect("grant");
        let during = HeldRule::read("probe", file.as_handle()).expect("rule");
        assert_eq!(during.protected(), before.protected());
        let list = during.aces.expect("list");
        let inherited = list.iter().position(|ace| ace.has(INHERITED_ACE));
        let granted = allowing(0, Rights::Read.mask(), &worker("one"));
        let granted = list.iter().position(|ace| *ace == granted);
        assert!(granted.is_some());
        assert!(inherited.is_none_or(|inherited| granted < Some(inherited)));
        revoke(file.as_handle(), &mark).expect("withdrawn");
        let after = HeldRule::read("probe", file.as_handle()).expect("rule");
        assert_eq!(after.aces, before.aces);
    }

    /// ´test:unit:rule-encoding-round-trips-and-refuses-truncation´
    #[test]
    fn rule_encoding_round_trips_and_refuses_truncation() {
        let mut foreign = allowing(0, Rights::Read.mask(), &system());
        foreign.words[0] |= 9;
        foreign.principal = None;
        let aces = vec![denying(&administrators()), foreign];
        let mut rule = held(system(), aces.clone());
        rule.control |= SE_DACL_AUTO_INHERITED;
        let mut words = rule.with_aces("probe", &aces).expect("encoded");
        // An owner is appended, because a rewrite of the list leaves it out.
        words[1] = u32::try_from(size_of_val(words.as_slice())).expect("offset");
        words.extend(super::sid_words(system().sid()));
        let parsed = HeldRule::parse("probe", &words).expect("parsed");
        assert_eq!(parsed.aces, Some(aces));
        assert_eq!(parsed.owner, system());
        assert!(parsed.protected());
        assert_ne!(parsed.control & SE_DACL_AUTO_INHERITED, 0);

        for length in 0..words.len() {
            assert!(
                HeldRule::parse("probe", &words[..length]).is_err(),
                "{length}"
            );
        }
        // A size of zero would otherwise repeat the same entry.
        words[7] &= 0xffff;
        assert!(HeldRule::parse("probe", &words).is_err());
    }

    /// ´test:unit:populate-covers-children-but-not-the-directory-itself´
    #[test]
    fn populate_covers_children_but_not_the_directory_itself() {
        // Listing, creating, removing children, traversing and reading; neither deletion
        // nor writing attributes nor changing the rule.
        assert_eq!(Rights::Populate.mask(), 0x0012_00ef);
        let policy = AccessPolicy::shared_folder(me(), worker("one")).for_subtree();
        let aces = policy.aces("probe", true).expect("entries");
        assert!(aces[1].passes_to(Kind::Directory));
        assert!(!aces[1].passes_to(Kind::File));
    }

    /// ´test:unit:further-entries-keep-their-reach-and-refuse-a-repeated-principal´
    #[test]
    fn further_entries_keep_their_reach_and_refuse_a_repeated_principal() {
        let (_root, dir) = place();
        let further = |name, rights| entry(worker(name), rights, Reach::Object);
        let policy = AccessPolicy::owner_and_writer(me(), worker("one"))
            .for_subtree()
            .with_entry(further("two", Rights::Read))
            .expect("another principal");
        let reaches = policy.entries().iter().map(|entry| entry.reach);
        assert!(reaches.eq([Reach::Subtree, Reach::Subtree, Reach::Object]));
        let made = create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory");
        verify_exact(made.as_handle(), &policy).expect("exact rule");

        // Neither other rights nor equal ones are merged, for the owner as for others.
        for repeated in [
            further("one", Rights::Read),
            further("two", Rights::Read),
            entry(me(), Rights::Full, Reach::Subtree),
        ] {
            assert!(matches!(
                policy.clone().with_entry(repeated),
                Err(AccessError::PrincipalRepeated)
            ));
        }

        let populated = AccessPolicy::owner_only(me())
            .with_entry(further("one", Rights::Populate))
            .expect("entry");
        assert!(matches!(
            create_new_with(&dir, OsStr::new("file"), &populated),
            Err(AccessError::Dir(DirError::KindMismatch))
        ));
    }

    /// ´test:unit:observed-rules-can-be-stated-again´
    #[test]
    fn observed_rules_can_be_stated_again() {
        let (_root, dir) = place();
        let policies = [
            AccessPolicy::owner_only(me()),
            AccessPolicy::shared_folder(me(), worker("one")),
            AccessPolicy::drop_box(me(), worker("one")).for_subtree(),
            AccessPolicy::owner_and_writer(me(), worker("one"))
                .for_subtree()
                .with_entry(entry(worker("two"), Rights::Read, Reach::Object))
                .expect("entry"),
        ];
        let mut seen = Vec::new();
        for (index, policy) in policies.iter().enumerate() {
            let make = |name: String, policy: &AccessPolicy| {
                let made = create_dir_with(&dir, OsStr::new(&name), policy).expect("directory");
                observed(made.as_handle()).expect("observed")
            };
            let first = make(format!("first-{index}"), policy);
            let stated = first.to_policy().expect("expressible");
            assert_eq!(stated, *policy);
            assert_eq!(make(format!("second-{index}"), &stated), first);
            assert!(!seen.contains(&first), "{index}");
            let text = format!("{first:?}");
            assert!(text.contains("owner full"), "{text}");
            assert!(!text.contains("S-1-"), "{text}");
            seen.push(first);
        }

        let policy = AccessPolicy::owner_and_readers(me(), worker("one"));
        let file = create_new_with(&dir, OsStr::new("file"), &policy).expect("file");
        let stated = observed(file.as_handle()).expect("observed").to_policy();
        assert_eq!(stated.expect("expressible"), policy);
    }

    /// ´test:unit:observed-rules-refuse-what-no-policy-states´
    #[test]
    fn observed_rules_refuse_what_no_policy_states() {
        let (_root, dir) = place();
        let own = allowing(0, Rights::Full.mask(), &me());
        let refused = |object: &Dir| {
            let error = observed(object.as_handle())
                .expect("observed")
                .to_policy()
                .expect_err("inexpressible rule");
            let AccessError::NotExpressible { found } = error else {
                panic!("another error: {error}");
            };
            assert!(!found.contains("S-1-"), "{found}");
            found
        };
        let read = Rights::Read.mask();
        for (index, (odd, word)) in [
            (denying(&worker("one")), "denied"),
            (allowing(0, FILE_READ_ATTRIBUTES, &worker("one")), "mask"),
            (
                allowing(OBJECT_INHERIT_ACE, read, &worker("one")),
                "for files below",
            ),
            (
                allowing(BELOW | INHERIT_ONLY_ACE, read, &worker("one")),
                "only",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("odd-{index}");
            let found = refused(&directory_with(&dir, &name, &[odd, own.clone()]));
            assert!(found.contains(word), "{found}");
        }
        // The temporary directory inherits its rule.
        assert!(refused(&dir).contains("unprotected"));

        // The host refuses to store an incomplete entry, so this one stays in memory.
        let mut rule =
            observed(directory_with(&dir, "plain", &[own]).as_handle()).expect("observed");
        rule.to_policy().expect("expressible before the change");
        rule.aces.as_mut().expect("list").push(uninterpreted(0));
        assert!(matches!(
            rule.to_policy(),
            Err(AccessError::NotExpressible { found }) if found.contains("entry of type 9")
        ));
        rule.aces = None;
        assert!(rule.to_policy().is_err());
    }

    /// ´test:unit:stand-ins-are-told-from-identities´
    #[test]
    fn stand_ins_are_told_from_identities() {
        assert_eq!(stand_in(&known(WinCreatorOwnerSid)), Some(0));
        assert_eq!(stand_in(&known(WinCreatorGroupSid)), Some(1));
        assert_eq!(stand_in(&known(WinCreatorOwnerRightsSid)), Some(4));
        for ordinary in [me(), system(), administrators(), worker("one")] {
            assert_eq!(stand_in(&ordinary), None);
        }
    }

    /// ´test:unit:read-check-names-an-untrusted-reader´
    #[test]
    fn read_check_names_an_untrusted_reader() {
        let (_root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), administrators());
        let file = managed(&dir, "file", &policy);
        let check = |trusted: &[Principal]| verify_only_trusted_can_read(file.as_handle(), trusted);
        check(&[me(), administrators()]).expect("trusted readers");
        assert_eq!(
            check(&[me()]).expect_err("untrusted reader").to_string(),
            "untrusted-reader: administrators read"
        );
        // Control: the check for writers passes the same reader.
        verify_only_trusted_can_replace(file.as_handle(), &[me()]).expect("no other writer");
    }

    /// ´test:unit:read-check-decides-each-marginal-case´
    #[test]
    fn read_check_decides_each_marginal_case() {
        let other = administrators();
        let verdict = |aces| untrusted_reader(&held(system(), aces), &[system()]);
        let read = Rights::Read.mask();
        assert!(verdict(vec![allowing(0, read, &system())]).is_none());
        for mask in [read, GENERIC_READ, GENERIC_ALL, WRITE_DAC, WRITE_OWNER] {
            assert!(
                verdict(vec![allowing(0, mask, &other)]).is_some(),
                "{mask:#x}"
            );
            assert!(verdict(vec![allowing(INHERITED_ACE, mask, &other)]).is_some());
            let below = allowing(BELOW | INHERIT_ONLY_ACE, mask, &other);
            assert!(verdict(vec![below]).is_none(), "{mask:#x}");
        }
        assert!(verdict(vec![allowing(0, Rights::Traverse.mask(), &other)]).is_none());
        assert!(verdict(vec![denying(&other)]).is_none());
        assert_eq!(
            verdict(vec![uninterpreted(0)]).as_deref(),
            Some("entry of type 9")
        );

        // A foreign owner and an absent list admit others without any entry.
        assert!(untrusted_reader(&held(other, Vec::new()), &[system()]).is_some());
        let mut open = held(system(), Vec::new());
        open.aces = None;
        assert!(untrusted_reader(&open, &[system()]).is_some());

        for kind in [
            WinCreatorOwnerSid,
            WinCreatorGroupSid,
            WinCreatorOwnerRightsSid,
        ] {
            let trusted = [system(), known(kind)];
            let rule = |flags| held(system(), vec![allowing(flags, read, &known(kind))]);
            assert!(untrusted_reader(&rule(0), &trusted).is_some(), "{kind}");
            let below = rule(BELOW | INHERIT_ONLY_ACE);
            assert!(untrusted_reader(&below, &trusted).is_none(), "{kind}");
        }
    }

    /// ´test:unit:inheritance-check-sees-a-writer-that-only-children-receive´
    #[test]
    fn inheritance_check_sees_a_writer_that_only_children_receive() {
        let (_root, dir) = place();
        let own = allowing(BELOW, Rights::Full.mask(), &me());
        let below = allowing(
            BELOW | INHERIT_ONLY_ACE,
            Rights::Modify.mask(),
            &administrators(),
        );
        let clean = directory_with(&dir, "clean", std::slice::from_ref(&own));
        let folder = directory_with(&dir, "folder", &[own, below]);
        for kind in [Kind::File, Kind::Directory] {
            let check = |folder: &Dir, trusted: &[Principal]| {
                verify_only_trusted_inherit(folder.as_handle(), kind, trusted)
            };
            check(&clean, &[me()]).expect("only the owner");
            check(&folder, &[me(), administrators()]).expect("trusted writer");
            assert_eq!(
                check(&folder, &[me()])
                    .expect_err("untrusted writer")
                    .to_string(),
                "untrusted-replacer: administrators modify"
            );
        }
        // Control: the check of the directory itself passes, and the child is open.
        verify_only_trusted_can_replace(folder.as_handle(), &[me()]).expect("directory");
        let child = create_new_inheriting(&folder, OsStr::new("child")).expect("child");
        assert!(matches!(
            verify_only_trusted_can_replace(child.as_handle(), &[me()]),
            Err(AccessError::UntrustedReplacer { .. })
        ));
        assert!(matches!(
            verify_only_trusted_inherit(child.as_handle(), Kind::File, &[me()]),
            Err(AccessError::Dir(DirError::KindMismatch))
        ));
    }

    /// ´test:unit:inheritance-check-decides-each-marginal-case´
    #[test]
    fn inheritance_check_decides_each_marginal_case() {
        let other = administrators();
        let trusted = [system()];
        let full = Rights::Full.mask();
        for (kind, flag, create) in [
            (Kind::File, OBJECT_INHERIT_ACE, FILE_ADD_FILE),
            (
                Kind::Directory,
                CONTAINER_INHERIT_ACE,
                FILE_ADD_SUBDIRECTORY,
            ),
        ] {
            let verdict = |aces| untrusted_heir(&held(system(), aces), kind, &trusted);
            for flags in [flag, flag | INHERIT_ONLY_ACE] {
                assert!(verdict(vec![allowing(flags, full, &system())]).is_none());
                assert!(verdict(vec![allowing(flags, GENERIC_ALL, &other)]).is_some());
                // The check says nothing about readers.
                assert!(verdict(vec![allowing(flags, GENERIC_READ, &other)]).is_none());
                assert!(verdict(vec![uninterpreted(flags)]).is_some());
            }
            // An entry that stays on the directory or passes to the other kind alone.
            assert!(verdict(vec![allowing(0, full, &other)]).is_none());
            assert!(verdict(vec![allowing(BELOW ^ flag, full, &other)]).is_none());
            let mut denied = denying(&other);
            denied.words[0] |= flag << 8;
            assert!(verdict(vec![denied]).is_none());

            assert!(untrusted_heir(&held(other.clone(), Vec::new()), kind, &trusted).is_some());
            let mut open = held(system(), Vec::new());
            open.aces = None;
            assert!(untrusted_heir(&open, kind, &trusted).is_some());

            let stand_in = |stand| allowing(flag | INHERIT_ONLY_ACE, full, &known(stand));
            assert!(verdict(vec![stand_in(WinCreatorOwnerSid)]).is_none());
            for creator in [
                allowing(0, create, &other),
                allowing(0, WRITE_DAC, &other),
                uninterpreted(0),
            ] {
                let found = verdict(vec![stand_in(WinCreatorOwnerSid), creator]);
                assert_eq!(found.as_deref(), Some("creator owner full"));
            }
            let reader = allowing(0, Rights::Read.mask(), &other);
            assert!(verdict(vec![stand_in(WinCreatorOwnerSid), reader]).is_none());
            for stand in [WinCreatorGroupSid, WinCreatorOwnerRightsSid] {
                assert!(verdict(vec![stand_in(stand)]).is_some(), "{stand}");
            }
        }
    }

    /// ´test:unit:complete-right-in-one-entry-is-reported´
    #[test]
    fn complete_right_in_one_entry_is_reported() {
        let (_root, dir) = place();
        let containers = known(WinBuiltinAnyPackageSid);
        let policy = AccessPolicy::owner_and_readers(me(), containers.clone());
        let file = managed(&dir, "file", &policy);
        let ask = |rights, principal: &Principal| {
            grants(file.as_handle(), rights, std::slice::from_ref(principal)).expect("answer")
        };
        assert!(ask(Rights::Read, &containers));
        assert!(!ask(Rights::Modify, &containers));
        assert!(!ask(Rights::Read, &worker("one")));
        assert!(matches!(
            grants(file.as_handle(), Rights::Populate, &[containers]),
            Err(AccessError::Dir(DirError::KindMismatch))
        ));
    }

    /// ´test:unit:granted-right-is-never-reported-too-favourably´
    #[test]
    fn granted_right_is_never_reported_too_favourably() {
        let read = Rights::Read.mask();
        let one = [system()];
        let answer = |aces| gives(&held(administrators(), aces), read, &one);
        let whole = allowing(0, read, &system());
        // The owner outside the set has no effect.
        assert!(answer(vec![whole.clone()]));
        assert!(answer(vec![allowing(INHERITED_ACE, read, &system())]));
        for spoiling in [denying(&worker("one")), uninterpreted(0)] {
            assert!(!answer(vec![spoiling, whole.clone()]));
        }
        // Reading without executing, and the right spread over two entries.
        let part = allowing(0, FILE_GENERIC_READ, &system());
        let rest = allowing(0, Rights::Traverse.mask(), &system());
        assert!(!answer(vec![part, rest]));
        for mask in [GENERIC_READ, GENERIC_ALL] {
            assert!(!answer(vec![allowing(0, mask, &system())]));
            assert!(!answer(vec![allowing(BELOW, mask, &system())]));
        }
        assert!(!answer(vec![allowing(
            BELOW | INHERIT_ONLY_ACE,
            read,
            &system()
        )]));
        let mut open = held(system(), Vec::new());
        open.aces = None;
        assert!(!gives(&open, read, &one));
        for kind in [
            WinCreatorOwnerSid,
            WinCreatorGroupSid,
            WinCreatorOwnerRightsSid,
        ] {
            let stand = [known(kind)];
            let rule = held(system(), vec![allowing(0, read, &stand[0])]);
            assert!(!gives(&rule, read, &stand), "{kind}");
        }
    }

    /// ´test:unit:inheriting-creation-takes-the-rule-of-the-directory´
    #[test]
    fn inheriting_creation_takes_the_rule_of_the_directory() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_and_readers(me(), worker("one")).for_subtree();
        let folder = create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory");
        let mut made = create_new_inheriting(&folder, OsStr::new("made")).expect("file");
        made.write_all(b"text").expect("write");
        made.rewind().expect("rewind");
        let mut text = String::new();
        made.read_to_string(&mut text).expect("read");
        assert_eq!(text, "text");

        let ordinary = root.path().join(r"folder\ordinary");
        std::fs::write(&ordinary, b"").expect("ordinary file");
        let ordinary = File::open(&ordinary).expect("ordinary file");
        let rule = |file: &File| HeldRule::read("probe", file.as_handle()).expect("rule");
        let (made_rule, ordinary_rule) = (rule(&made), rule(&ordinary));
        assert_eq!(made_rule.owner, me());
        assert_eq!(made_rule.aces, ordinary_rule.aces);
        assert_eq!(made_rule.protected(), ordinary_rule.protected());

        assert!(matches!(
            create_new_inheriting(&folder, OsStr::new("made")),
            Err(AccessError::Dir(DirError::AlreadyExists))
        ));
        let kept = std::fs::read(root.path().join(r"folder\made")).expect("content");
        assert_eq!(kept, b"text");
        assert!(matches!(
            create_new_inheriting(&folder, OsStr::new("a:b")),
            Err(AccessError::Dir(DirError::NameRefused(_)))
        ));
    }

    /// ´test:unit:a-directory-that-passes-nothing-on-refuses-inheritance´
    #[test]
    fn a_directory_that_passes_nothing_on_refuses_inheritance() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_only(me());
        let folder = create_dir_with(&dir, OsStr::new("folder"), &policy).expect("directory");
        for kind in [Kind::File, Kind::Directory] {
            assert!(matches!(
                verify_only_trusted_inherit(folder.as_handle(), kind, &[me()]),
                Err(AccessError::NothingInherited)
            ));
        }
        assert!(matches!(
            create_new_inheriting(&folder, OsStr::new("file")),
            Err(AccessError::NothingInherited)
        ));
        assert_eq!(folder.read_dir().expect("listing"), []);

        // Control: the host gives an ordinary file the default rule of the token.
        let path = root.path().join(r"folder\file");
        std::fs::write(&path, b"").expect("ordinary file");
        let file = File::open(&path).expect("ordinary file");
        let rule = HeldRule::read("probe", file.as_handle()).expect("rule");
        let me = me();
        assert!(
            rule.aces
                .expect("list")
                .iter()
                .any(|ace| ace.principal.as_ref() != Some(&me))
        );
    }

    /// A group that every process of the test holds, in place of a loop's mark, which no
    /// ordinary process can carry.
    fn mark() -> Principal {
        known(WinAuthenticatedUserSid)
    }

    /// The rule of an area with the calling account in place of `SYSTEM` as owner, which
    /// no ordinary process can assign.
    fn area() -> AccessPolicy {
        AccessPolicy::area(me(), mark()).expect("area rule")
    }

    /// The fixed text is the rule that `superloop-entry` gives a loop folder, without its
    /// owner, for the group of [`mark`].
    /// ´test:unit:area-rule-equals-the-text-of-the-entry-service´
    #[test]
    fn area_rule_equals_the_text_of_the_entry_service() {
        let rule = AccessPolicy::loop_area(mark()).expect("area rule");
        assert_eq!(rule.owner, system());
        assert_eq!(rule.entries, area().entries);

        let (_root, dir) = place();
        let text =
            "D:P(A;OICI;FA;;;SY)(A;;0x1200ef;;;S-1-5-11)(A;OICIIO;FA;;;S-1-5-11)(A;OICI;RC;;;OW)";
        let descriptor = SecurityDescriptor::from_sddl("probe", text).expect("descriptor");
        let request = OpenRequest {
            disposition: Disposition::CreateNew(&descriptor),
            ..OpenRequest::existing(Kind::Directory, Access::Write)
        };
        let made =
            open_component(dir.as_handle(), OsStr::new("service"), &request).expect("folder");
        verify_exact(made.as_handle(), &area()).expect("rule of the service");
        let found = HeldRule::read("probe", made.as_handle()).expect("rule");
        assert_eq!(found.aces, Some(rule.aces("probe", true).expect("entries")));
        let own = create_dir_with(&dir, OsStr::new("layer"), &area()).expect("folder");
        assert_eq!(
            observed(own.as_handle()).expect("observed"),
            observed(made.as_handle()).expect("observed")
        );
        // An extension to children leaves the mark's complete rights off the folder.
        assert!(!rule.for_subtree().aces("probe", true).expect("entries")[2].applies_here());
    }

    /// ´test:unit:area-rule-refuses-who-cannot-be-a-mark´
    #[test]
    fn area_rule_refuses_who_cannot_be_a_mark() {
        let (_root, dir) = place();
        let path = dir.current_path().expect("path");
        for other in [
            me(),
            system(),
            known(WinCreatorOwnerSid),
            known(WinCreatorOwnerRightsSid),
        ] {
            for refusal in [
                AccessPolicy::loop_area(other.clone()).map(drop),
                verify_inherits_area(dir.as_handle(), &other),
                open_area(&path, &other).map(drop),
            ] {
                assert!(matches!(refusal, Err(AccessError::NoMark)));
            }
        }
    }

    /// ´test:unit:entries-for-children-alone-are-refused-on-files´
    #[test]
    fn entries_for_children_alone_are_refused_on_files() {
        let (root, dir) = place();
        let policy = AccessPolicy::owner_only(me())
            .with_entry(entry(worker("one"), Rights::Read, Reach::Below))
            .expect("entry");
        assert!(matches!(
            create_new_with(&dir, OsStr::new("file"), &policy),
            Err(AccessError::Dir(DirError::KindMismatch))
        ));
        assert!(!root.path().join("file").exists());
    }

    /// ´test:unit:area-opens-below-a-parent-that-the-caller-may-not-open´
    #[test]
    fn area_opens_below_a_parent_that_the_caller_may_not_open() {
        let (_root, dir) = place();
        let open = AccessPolicy::owner_only(me());
        let parent = create_dir_with(&dir, OsStr::new("closed"), &open).expect("parent");
        drop(create_dir_with(&parent, OsStr::new("area"), &area()).expect("area"));
        let path = parent.current_path().expect("path").join("area");
        drop(parent);
        let parent = dir
            .open_dir(Path::new("closed"), Access::Manage)
            .expect("managed parent");
        // Like the folders of the service: an entry for the system and for nobody else.
        let closed = AccessPolicy {
            owner: me(),
            entries: vec![entry(system(), Rights::Full, Reach::Subtree)],
        };
        apply(parent.as_handle(), &closed).expect("closed parent");
        let listing = std::fs::read_dir(path.parent().expect("parent")).map(drop);
        let descent = Dir::open_root(&path).map(drop);
        let held = open_ruled(&path, &area());
        let other_owner = open_area(&path, &mark()).map(drop);
        let upper = PathBuf::from(path.to_str().expect("text").to_ascii_uppercase());
        let other_case = open_ruled(&upper, &area()).map(drop);
        // The parent opens again before any claim, so that a failure leaves no closed folder.
        apply(parent.as_handle(), &open).expect("open parent");

        assert!(listing.is_err());
        assert!(matches!(descent, Err(DirError::System(_))));
        let held = held.expect("area by its path");
        other_case.expect("area in another spelling");
        assert_eq!(held.current_path().expect("path"), path);
        drop(create_new_inheriting(&held, OsStr::new("file")).expect("file in the area"));
        assert_eq!(held.read_dir().expect("listing").len(), 1);
        // The owner is not the system, so the public operation refuses this area.
        let Err(AccessError::Mismatch { expected, found }) = other_owner else {
            panic!("another outcome: {other_owner:?}");
        };
        assert!(
            expected.starts_with("owned by owner, protected"),
            "{expected}"
        );
        assert!(
            found.starts_with("owned by an unlisted principal"),
            "{found}"
        );
        assert!(!found.contains("S-1-"), "{found}");
    }

    /// ´test:unit:area-opener-follows-no-link-and-takes-no-other-object´
    #[test]
    fn area_opener_follows_no_link_and_takes_no_other_object() {
        let (_root, dir) = place();
        let root = dir.current_path().expect("path");
        let open = AccessPolicy::owner_only(me());
        let parent = create_dir_with(&dir, OsStr::new("parent"), &open).expect("parent");
        drop(create_dir_with(&parent, OsStr::new("area"), &area()).expect("area"));
        let path = root.join(r"parent\area");
        junction(&root.join("last"), &path);
        junction(&root.join("above"), &root.join("parent"));
        std::fs::write(root.join("file"), b"").expect("file");
        let refusal = |path: &Path| match open_ruled(path, &area()) {
            Err(AccessError::Dir(error)) => error,
            other => panic!("another outcome: {other:?}"),
        };
        drop(open_ruled(&path, &area()).expect("control: the area itself"));
        assert!(
            matches!(refusal(&root.join("last")), DirError::LinkRefused(name) if name == "last")
        );
        let above = root.join(r"above\area");
        assert!(above.is_dir(), "control: the path leads to the area");
        assert!(matches!(refusal(&above), DirError::LinkRefused(whole) if whole == *above));
        assert!(matches!(
            refusal(&root.join("file")),
            DirError::KindMismatch
        ));
        assert!(matches!(refusal(&root.join("absent")), DirError::NotFound));
        assert!(matches!(
            refusal(Path::new(r"parent\area")),
            DirError::PathForm
        ));
        assert!(matches!(
            refusal(&root.join(r"parent\..\parent\area")),
            DirError::NameRefused(_)
        ));

        // An entered process can turn its empty folder into a link.
        turn_into_junction(&path, &root.join("parent"));
        assert!(matches!(refusal(&path), DirError::LinkRefused(name) if name == "area"));
    }

    /// ´test:unit:area-opener-refuses-each-deviating-entry´
    #[test]
    fn area_opener_refuses_each_deviating_entry() {
        let (_root, dir) = place();
        let root = dir.current_path().expect("path");
        let with = |added: AccessEntry| {
            let mut policy = area();
            policy.entries.push(added);
            policy
        };
        let mut without_bound = area();
        without_bound.entries.pop().expect("bound on the owner");
        let mut wider = area();
        wider.entries[2].reach = Reach::Subtree;
        for (name, policy) in [
            ("account", with(entry(me(), Rights::Full, Reach::Subtree))),
            (
                "account-reads",
                with(entry(me(), Rights::Read, Reach::Object)),
            ),
            (
                "reader",
                with(entry(worker("one"), Rights::Read, Reach::Below)),
            ),
            ("unbound-owner", without_bound),
            ("mark-rules-folder", wider),
        ] {
            drop(create_dir_with(&dir, OsStr::new(name), &policy).expect("folder"));
            let outcome = open_ruled(&root.join(name), &area());
            assert!(
                matches!(outcome, Err(AccessError::Mismatch { .. })),
                "{name}"
            );
        }
        // A folder of the owner with an ordinary, inherited rule.
        std::fs::create_dir(root.join("ordinary")).expect("folder");
        assert!(matches!(
            open_ruled(&root.join("ordinary"), &area()),
            Err(AccessError::Mismatch { .. })
        ));
    }

    /// ´test:unit:content-of-an-area-carries-what-the-host-passes-on´
    #[test]
    fn content_of_an_area_carries_what_the_host_passes_on() {
        let (_root, dir) = place();
        let folder = create_dir_with(&dir, OsStr::new("area"), &area()).expect("area");
        let path = folder.current_path().expect("path");
        std::fs::create_dir_all(path.join(r"one\two")).expect("directories");
        std::fs::write(path.join(r"one\two\file"), b"").expect("ordinary file");
        drop(create_new_inheriting(&folder, OsStr::new("made")).expect("inheriting file"));
        let check = |object: &File| verify_inherits_area(object.as_handle(), &mark());
        let file = |name: &str| {
            folder
                .open_file(Path::new(name), Access::Manage)
                .expect("file in the area")
        };
        for name in ["one", r"one\two"] {
            let inner = folder
                .open_dir(Path::new(name), Access::Read)
                .expect("directory in the area");
            verify_inherits_area(inner.as_handle(), &mark()).expect(name);
            assert!(verify_inherits_area(inner.as_handle(), &worker("one")).is_err());
        }
        check(&file("made")).expect("inheriting file");
        let inner = file(r"one\two\file");
        check(&inner).expect("ordinary file");

        // The folder itself, one further entry, and a rule that a program set itself.
        assert!(matches!(
            verify_inherits_area(folder.as_handle(), &mark()),
            Err(AccessError::Mismatch { .. })
        ));
        for further in [me(), worker("one")] {
            let placed = grant(
                inner.as_handle(),
                entry(further, Rights::Read, Reach::Object),
            );
            let placed = placed.expect("grant");
            assert!(matches!(check(&inner), Err(AccessError::Mismatch { .. })));
            revoke(inner.as_handle(), &placed).expect("withdrawn");
            check(&inner).expect("the passed rule again");
        }
        let own = create_new_with(&folder, OsStr::new("own"), &AccessPolicy::owner_only(me()));
        assert!(matches!(
            check(&own.expect("file")),
            Err(AccessError::Mismatch { .. })
        ));
    }

    /// ´test:unit:inheritance-from-an-area-needs-an-open-and-complete-list´
    #[test]
    fn inheritance_from_an_area_needs_an_open_and_complete_list() {
        let policy = AccessPolicy::area_content(me(), mark()).expect("content rule");
        let expected = policy.aces("probe", true).expect("entries");
        let rule = |aces: Vec<Ace>| HeldRule {
            control: 0,
            ..held(me(), aces)
        };
        assert!(passed_on(&rule(expected.clone()), &expected));
        assert!(!passed_on(&held(me(), expected.clone()), &expected));
        let inherited = expected.iter().cloned().map(|mut ace| {
            ace.words[0] |= INHERITED_ACE << 8;
            ace
        });
        assert!(passed_on(&rule(inherited.collect()), &expected));
        for index in 0..expected.len() {
            let mut shorter = expected.clone();
            shorter.remove(index);
            assert!(!passed_on(&rule(shorter), &expected), "{index}");
        }
        for further in [denying(&worker("one")), uninterpreted(0)] {
            let mut longer = expected.clone();
            longer.push(further);
            assert!(!passed_on(&rule(longer), &expected));
        }
        let mut open = rule(Vec::new());
        open.aces = None;
        assert!(!passed_on(&open, &expected));
    }

    /// Holds the measured behaviour behind the contracts of `shared_folder` and
    /// `drop_box`: a directory that was held before it became a junction serves no open,
    /// creation or move any more, whatever the rights of the held value. Its path leads to
    /// the target, which only a comparison of identities shows.
    /// ´test:unit:held-directory-that-becomes-a-link-does-not-reach-its-target´
    #[test]
    fn held_directory_that_becomes_a_link_does_not_reach_its_target() {
        let (root, dir) = place();
        let target = root.path().join("target");
        std::fs::create_dir(&target).expect("target");
        std::fs::write(target.join("inside"), b"").expect("file in the target");
        let policy = AccessPolicy::owner_only(me());
        let made = create_dir_with(&dir, OsStr::new("shared"), &policy).expect("directory");
        let mut values = vec![made];
        for access in [
            Access::Traverse,
            Access::Read,
            Access::ReadPreserving,
            Access::Write,
            Access::Manage,
        ] {
            values.push(dir.open_dir(Path::new("shared"), access).expect("held"));
        }
        stage(&dir, OsStr::new("outside"), b"", &policy).expect("entry outside");
        let expected = {
            let outside = dir.open_file(Path::new("outside"), Access::Read);
            identity(outside.expect("entry outside").as_handle()).expect("identity")
        };
        let entry = OsStr::new("entry");
        let outside = OsStr::new("outside");
        // Control: every value serves these steps while the directory is no link.
        for held in &values {
            stage(held, entry, b"", &policy).expect("created");
            held.open_file(Path::new(entry), Access::Read)
                .expect("opened");
            held.remove(entry, Kind::File).expect("removed");
            move_between(&dir, outside, expected, None, held, entry, false).expect("moved in");
            move_between(held, entry, expected, None, &dir, outside, false).expect("moved out");
        }

        turn_into_junction(&root.path().join("shared"), &target);
        assert!(matches!(
            dir.open_dir(Path::new("shared"), Access::Read),
            Err(DirError::LinkRefused(_))
        ));
        let refusal = format!("(os error {ERROR_CANT_RESOLVE_FILENAME})");
        for held in &values {
            let path = held.current_path().expect("path");
            assert!(path.join("inside").exists());
            let reached = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .expect("directory by path");
            assert_ne!(
                identity(reached.as_handle()).expect("identity"),
                identity(held.as_handle()).expect("identity")
            );
            // Only the target has an entry of this name.
            let opened = held.open_file(Path::new("inside"), Access::Read);
            let created = create_new_with(held, entry, &policy);
            let below = create_dir_with(held, entry, &policy);
            let staged = stage(held, entry, b"", &policy);
            let moved = move_between(&dir, outside, expected, None, held, entry, false);
            for (step, outcome) in [
                ("open", opened.map(drop).map_err(|error| detail(&error))),
                ("create", created.map(drop).map_err(|error| detail(&error))),
                (
                    "create below",
                    below.map(drop).map_err(|error| detail(&error)),
                ),
                ("stage", staged.map_err(|error| detail(&error))),
                ("move in", moved.map(drop).map_err(|error| detail(&error))),
            ] {
                let answer = outcome.expect_err(step);
                assert!(answer.contains(&refusal), "{step}: {answer}");
            }
        }
        let names = std::fs::read_dir(&target)
            .expect("target listing")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, ["inside"]);
        assert!(root.path().join("outside").exists());
    }

    /// Run commands of the host's command interpreter in a container.
    fn run_in_container(profile: &str, commands: &str) {
        let root = PathBuf::from(std::env::var_os("SystemRoot").expect("system root"));
        let system = root.join("System32");
        let record = StartRecord {
            program: system.join("cmd.exe"),
            arguments: vec!["/d".into(), "/c".into(), commands.into()],
            environment: vec![("SystemRoot".into(), root.into_os_string())],
            directory: system,
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        };
        let confinement = Confinement {
            profile: profile.to_owned(),
            network: Network::None,
            grants: Vec::new(),
        };
        let started = start_confined(record, &confinement).expect("started");
        let ended = started.unit.wait(Some(Duration::from_secs(30)));
        assert!(matches!(ended, Ok(Wait::Exited(_))));
        started.end().expect("ended");
    }

    /// Measures that a container removes and renames children of the owner in a shared
    /// folder but does not remove the folder. A reader's rule is the control.
    /// ´test:unit:container-replaces-children-of-a-shared-folder-only´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn container_replaces_children_of_a_shared_folder_only() {
        let profile = "superloop.test.run.populate";
        let worker = ensure_profile(profile).expect("profile");
        let (root, dir) = place();
        let readable = AccessPolicy::owner_and_readers(me(), worker.clone());
        let mut results = Vec::new();
        for (name, policy) in [
            ("shared", AccessPolicy::shared_folder(me(), worker)),
            ("read", readable.clone()),
        ] {
            let folder = create_dir_with(&dir, OsStr::new(name), &policy).expect("directory");
            for child in ["first", "second"] {
                drop(create_new_with(&folder, OsStr::new(child), &readable).expect("child"));
            }
            drop(folder);
            let empty = format!("{name}-empty");
            drop(create_dir_with(&dir, OsStr::new(&empty), &policy).expect("empty directory"));
            let (path, empty) = (root.path().join(name), root.path().join(empty));
            run_in_container(
                profile,
                &format!(
                    r"del {0}\first & ren {0}\second third & rmdir {1}",
                    path.display(),
                    empty.display()
                ),
            );
            results.push((
                path.join("first").exists(),
                path.join("third").exists(),
                empty.exists(),
            ));
        }
        remove_profile(profile).expect("removed");
        assert_eq!(results, [(false, true, true), (true, false, true)]);
    }
}
