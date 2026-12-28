//! Token contents as plain values, and every rule that compares them.
//!
//! The rules carry the numbers P1 to P5 for the caller and N1 to N16 for the
//! finished token. They read no system state.

use crate::entry_mark::{Marks, SidText, is_own_branch};
use crate::refusal::{Refusal, Word};

/// `SE_GROUP_ENABLED`: the group takes part in access checks.
pub const GROUP_ENABLED: u32 = 0x4;
/// `SE_GROUP_USE_FOR_DENY_ONLY`: only refusing entries see the group.
pub const GROUP_DENY_ONLY: u32 = 0x10;
/// `SE_GROUP_LOGON_ID`: the group names a logon session.
pub const GROUP_LOGON_ID: u32 = 0xC000_0000;
/// Medium integrity, the only level of an admitted caller.
pub const INTEGRITY_MEDIUM: u32 = 0x2000;
/// `GENERIC_ALL`.
pub const FULL_ACCESS: u32 = 0x1000_0000;
/// `GENERIC_READ | GENERIC_EXECUTE`.
pub const READ_ACCESS: u32 = 0xA000_0000;
/// SID of the system account.
pub const SYSTEM: &str = "S-1-5-18";
/// SID of the administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";

/// Start of every SID that names a logon session.
const LOGON_BRANCH: &str = "S-1-5-5-";
/// Logon types of a person at the host: interactive, unlock, remote interactive,
/// and the cached forms of the three.
const INTERACTIVE_LOGONS: &[u32] = &[2, 7, 10, 11, 12, 13];

/// Groups that the caller may carry and the finished token may lack:
/// `INTERACTIVE`, `CONSOLE LOGON`, `LOCAL` and the cloud account authentication.
///
/// Measured on Windows 11 build 26300 with a linked account at the local console:
/// the logon leaves out these four and no other active group. Each addition is a
/// decision by hand after a measurement, because refusing entries for an absent
/// group lose their effect.
pub const ABSENT_ALLOWED: &[&str] = &["S-1-5-4", "S-1-2-1", "S-1-2-0", "S-1-5-64-36"];

/// One group of a token. The integrity label is no group here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupFact {
    /// SID of the group.
    pub sid: SidText,
    /// Attribute bits as the system reports them.
    pub attributes: u32,
}

impl GroupFact {
    /// Whether the group admits: enabled and not deny-only.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.attributes & GROUP_ENABLED != 0 && !self.is_deny_only()
    }

    /// Whether only refusing entries see the group.
    #[must_use]
    pub const fn is_deny_only(&self) -> bool {
        self.attributes & GROUP_DENY_ONLY != 0
    }

    /// Whether the group names a logon session.
    #[must_use]
    pub const fn is_logon(&self) -> bool {
        self.attributes & GROUP_LOGON_ID == GROUP_LOGON_ID
    }
}

/// One allowing entry of a default access list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantFact {
    /// SID the entry admits.
    pub sid: SidText,
    /// Access mask of the entry.
    pub mask: u32,
}

/// Kind of a token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenKind {
    /// Token that a process starts with.
    Primary,
    /// Token that a thread acts with.
    Impersonation,
}

/// Elevation type of a token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Elevation {
    /// The account has no split token.
    Default,
    /// The elevated half of a split token.
    Full,
    /// The ordinary half of a split token.
    Limited,
}

/// Everything the rules read from one token and, for a process, from it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors one independent token property"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenFacts {
    /// SID of the user.
    pub user: SidText,
    /// Whether the user itself is deny-only.
    pub user_deny_only: bool,
    /// Groups without the integrity label.
    pub groups: Vec<GroupFact>,
    /// Identifiers of all privileges present, enabled or not.
    pub privileges: Vec<u64>,
    /// Identifier of the logon session.
    pub logon_session: u64,
    /// Logon type of that session; `None` where it was not read.
    pub logon_type: Option<u32>,
    /// Terminal session.
    pub session: u32,
    /// Integrity level as its relative identifier.
    pub integrity: u32,
    /// Mandatory policy bits.
    pub mandatory_policy: u32,
    /// Whether the token is elevated.
    pub elevated: bool,
    /// Elevation type.
    pub elevation: Elevation,
    /// Whether the token belongs to an app container.
    pub app_container: bool,
    /// Number of restricting SIDs.
    pub restricting_sids: usize,
    /// Whether the token has UI access.
    pub ui_access: bool,
    /// Whether the process may not create children; `false` for a bare token.
    pub children_forbidden: bool,
    /// Kind of the token.
    pub kind: TokenKind,
    /// Default owner of new objects.
    pub owner: SidText,
    /// Default access list; `None` admits everyone.
    pub default_access: Option<Vec<GrantFact>>,
}

impl TokenFacts {
    /// Whether the token is elevated by its flag or by its type.
    #[must_use]
    pub fn is_elevated(&self) -> bool {
        self.elevated || self.elevation == Elevation::Full
    }

    /// The group entry for `sid`.
    #[must_use]
    pub fn group(&self, sid: &SidText) -> Option<&GroupFact> {
        self.groups.iter().find(|group| group.sid == *sid)
    }

    /// Whether `sid` is an active group.
    #[must_use]
    pub fn has_active(&self, sid: &SidText) -> bool {
        self.group(sid).is_some_and(GroupFact::is_active)
    }

    /// Groups that name a logon session. A token with a carried logon SID has two.
    pub fn logon_sids(&self) -> impl Iterator<Item = &SidText> {
        self.groups
            .iter()
            .filter(|group| group.is_logon())
            .map(|group| &group.sid)
    }
}

/// Changes that turn a fresh logon token into one no stronger than the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirrorPlan {
    /// Groups to make deny-only.
    pub disable: Vec<SidText>,
    /// Privileges to delete.
    pub delete_privileges: Vec<u64>,
    /// Integrity level to set.
    pub integrity: u32,
    /// Mandatory policy to set.
    pub mandatory_policy: u32,
    /// Terminal session to set.
    pub session: u32,
    /// Default owner to set.
    pub owner: SidText,
    /// Default access list to set, never copied from the caller.
    pub default_access: Vec<GrantFact>,
}

/// Admit a caller by the rules P1 to P5, each at both tokens.
///
/// The app container answer of an identification token proves nothing alone, so
/// the process token decides there; P4 binds it to the pipe token. Afterwards
/// the facts of the process token are the caller everywhere.
///
/// # Errors
/// Returns the word of the first broken rule.
pub fn admit_caller(
    pipe: &TokenFacts,
    process: &TokenFacts,
    owners: &[SidText],
) -> Result<(), Refusal> {
    for token in [pipe, process] {
        admit_token(token, owners)?;
    }
    // P4 binds both tokens to one logon session, so its type is needed once.
    if process.logon_type.is_none() {
        return Err(Word::CallerNotAttested.into());
    }
    if !same_identity(pipe, process) {
        return Err(Word::CallerProcessMismatch.into());
    }
    Ok(())
}

/// Rules P1, P2, P3 and P5 at one token. The more exact word comes first: an app
/// container also runs at low integrity, and an elevated caller at high.
fn admit_token(token: &TokenFacts, owners: &[SidText]) -> Result<(), Refusal> {
    let rules = [
        (owners.contains(&token.user), Word::CallerNotOwner),
        (!token.app_container, Word::CallerContained),
        (!token.is_elevated(), Word::CallerElevated),
        (token.integrity == INTEGRITY_MEDIUM, Word::CallerIntegrity),
        (
            token.restricting_sids == 0 && !token.user_deny_only && !token.children_forbidden,
            Word::CallerRestricted,
        ),
        (
            !token.groups.iter().any(|group| is_own_branch(&group.sid)),
            Word::CallerEntered,
        ),
        (token.session != 0, Word::CallerSession),
        (
            token
                .logon_type
                .is_none_or(|kind| INTERACTIVE_LOGONS.contains(&kind)),
            Word::CallerLogonType,
        ),
    ];
    rules
        .into_iter()
        .find(|(holds, _)| !holds)
        .map_or(Ok(()), |(_, word)| Err(word.into()))
}

/// Rule P4: both tokens carry the same identity with the same powers.
fn same_identity(pipe: &TokenFacts, process: &TokenFacts) -> bool {
    let groups = |token: &TokenFacts| {
        let mut groups: Vec<_> = token
            .groups
            .iter()
            .map(|group| (group.sid.clone(), group.is_active(), group.is_deny_only()))
            .collect();
        groups.sort();
        groups
    };
    let privileges = |token: &TokenFacts| {
        let mut privileges = token.privileges.clone();
        privileges.sort_unstable();
        privileges
    };
    pipe.user == process.user
        && pipe.logon_session == process.logon_session
        && pipe.session == process.session
        && pipe.integrity == process.integrity
        && pipe.elevated == process.elevated
        && pipe.elevation == process.elevation
        && groups(pipe) == groups(process)
        && privileges(pipe) == privileges(process)
}

/// Compute the changes for `fresh` from the process token of the caller.
#[must_use]
pub fn mirror_plan(caller: &TokenFacts, fresh: &TokenFacts, marks: &Marks) -> MirrorPlan {
    MirrorPlan {
        disable: fresh
            .groups
            .iter()
            .filter(|group| {
                !group.is_deny_only()
                    && !group.is_logon()
                    && !marks.contains(&group.sid)
                    && !caller.has_active(&group.sid)
            })
            .map(|group| group.sid.clone())
            .collect(),
        delete_privileges: fresh
            .privileges
            .iter()
            .copied()
            .filter(|privilege| !caller.privileges.contains(privilege))
            .collect(),
        integrity: caller.integrity,
        mandatory_policy: caller.mandatory_policy,
        session: caller.session,
        owner: caller.user.clone(),
        default_access: expected_access(caller),
    }
}

/// Default access list of an entered token: the user and the system in full, the
/// logon session of the caller for reading. The plan sets it and N16 expects it.
fn expected_access(caller: &TokenFacts) -> Vec<GrantFact> {
    let full = std::iter::once(caller.user.clone()).chain(SidText::parse(SYSTEM));
    full.map(|sid| GrantFact {
        sid,
        mask: FULL_ACCESS,
    })
    .chain(caller.logon_sids().map(|sid| GrantFact {
        sid: sid.clone(),
        mask: READ_ACCESS,
    }))
    .collect()
}

/// Broken condition of a finished token.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Breach {
    /// The user differs from the caller or is deny-only.
    N1,
    /// The token is not a primary token.
    N2,
    /// The token is elevated.
    N3,
    /// A group is active beyond the caller, the marks and the own logon SID.
    N4,
    /// The active SIDs of the own branch are not exactly the marks.
    N5,
    /// A privilege is present that the caller lacks.
    N6,
    /// The integrity level differs from the caller.
    N7,
    /// The terminal session differs from the caller.
    N8,
    /// The token is contained or has restricting SIDs.
    N9,
    /// The mandatory policy lacks a bit of the caller.
    N10,
    /// The logon SID of the caller is not active.
    N11,
    /// UI access is set.
    N12,
    /// The default owner is not the user.
    N13,
    /// A deny-only group of the caller is absent or not deny-only.
    N14,
    /// An active group of the caller is absent without being admitted as absent.
    N15,
    /// The default access list is not the one of the plan.
    N16,
}

impl Breach {
    /// Every condition in its order.
    pub const ALL: &[Self] = &[
        Self::N1,
        Self::N2,
        Self::N3,
        Self::N4,
        Self::N5,
        Self::N6,
        Self::N7,
        Self::N8,
        Self::N9,
        Self::N10,
        Self::N11,
        Self::N12,
        Self::N13,
        Self::N14,
        Self::N15,
        Self::N16,
    ];

    /// Number of the condition, for the refusal and the report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::N1 => "N1",
            Self::N2 => "N2",
            Self::N3 => "N3",
            Self::N4 => "N4",
            Self::N5 => "N5",
            Self::N6 => "N6",
            Self::N7 => "N7",
            Self::N8 => "N8",
            Self::N9 => "N9",
            Self::N10 => "N10",
            Self::N11 => "N11",
            Self::N12 => "N12",
            Self::N13 => "N13",
            Self::N14 => "N14",
            Self::N15 => "N15",
            Self::N16 => "N16",
        }
    }
}

/// Return every broken condition of `result`; an empty list admits the start.
///
/// `caller` holds the facts of the process token, as in [`mirror_plan`].
#[must_use]
pub fn verify_result(caller: &TokenFacts, result: &TokenFacts, marks: &Marks) -> Vec<Breach> {
    let conditions = [
        (
            Breach::N1,
            result.user == caller.user && !result.user_deny_only,
        ),
        (Breach::N2, result.kind == TokenKind::Primary),
        (Breach::N3, !result.is_elevated()),
        (
            Breach::N4,
            active_groups_are_admitted(caller, result, marks),
        ),
        (Breach::N5, own_branch_is_exact(result, marks)),
        (
            Breach::N6,
            result
                .privileges
                .iter()
                .all(|privilege| caller.privileges.contains(privilege)),
        ),
        (Breach::N7, result.integrity == caller.integrity),
        (Breach::N8, result.session == caller.session),
        (
            Breach::N9,
            !result.app_container && result.restricting_sids == 0,
        ),
        (
            Breach::N10,
            result.mandatory_policy & caller.mandatory_policy == caller.mandatory_policy,
        ),
        (
            Breach::N11,
            // A caller without a logon SID has no window station to share.
            caller.logon_sids().next().is_some()
                && caller.logon_sids().all(|sid| result.has_active(sid)),
        ),
        (Breach::N12, !result.ui_access),
        (Breach::N13, result.owner == caller.user),
        (Breach::N14, deny_only_groups_are_kept(caller, result)),
        (Breach::N15, active_groups_are_present(caller, result)),
        (
            Breach::N16,
            result.default_access.as_ref() == Some(&expected_access(caller)),
        ),
    ];
    conditions
        .into_iter()
        .filter(|(_, holds)| !holds)
        .map(|(breach, _)| breach)
        .collect()
}

/// N4. A disabled group counts like an active one, because its process could enable
/// it. The token does not say which logon SID is its own, so one that the caller
/// lacks is admitted as the own one, and a second is not.
fn active_groups_are_admitted(caller: &TokenFacts, result: &TokenFacts, marks: &Marks) -> bool {
    let mut own_logon_sids = 0;
    for group in result.groups.iter().filter(|group| !group.is_deny_only()) {
        if group.sid.as_str() == ADMINISTRATORS {
            return false;
        }
        if caller.has_active(&group.sid) || marks.contains(&group.sid) {
            continue;
        }
        if !group.is_logon() || !group.sid.as_str().starts_with(LOGON_BRANCH) {
            return false;
        }
        own_logon_sids += 1;
    }
    own_logon_sids <= 1
}

/// N5: every mark is active, and no other SID of the own branch is present.
fn own_branch_is_exact(result: &TokenFacts, marks: &Marks) -> bool {
    marks.iter().all(|mark| result.has_active(mark))
        && result
            .groups
            .iter()
            .all(|group| !is_own_branch(&group.sid) || marks.contains(&group.sid))
}

/// N14: what only refuses at the caller is present and only refuses.
fn deny_only_groups_are_kept(caller: &TokenFacts, result: &TokenFacts) -> bool {
    caller
        .groups
        .iter()
        .filter(|group| group.is_deny_only())
        .all(|denied| {
            result.group(&denied.sid).is_some()
                && result
                    .groups
                    .iter()
                    .filter(|group| group.sid == denied.sid)
                    .all(GroupFact::is_deny_only)
        })
}

/// N15: active groups of the caller remain visible to refusing entries. N11
/// covers the logon SID.
fn active_groups_are_present(caller: &TokenFacts, result: &TokenFacts) -> bool {
    caller
        .groups
        .iter()
        .filter(|group| group.is_active() && !group.is_logon())
        .all(|group| {
            ABSENT_ALLOWED.contains(&group.sid.as_str())
                || result
                    .group(&group.sid)
                    .is_some_and(|kept| kept.is_active() || kept.is_deny_only())
        })
}

#[cfg(test)]
mod tests {
    use super::{
        ABSENT_ALLOWED, ADMINISTRATORS, Breach, Elevation, FULL_ACCESS, GROUP_DENY_ONLY,
        GROUP_ENABLED, GROUP_LOGON_ID, GroupFact, INTEGRITY_MEDIUM, MirrorPlan, READ_ACCESS,
        SYSTEM, TokenFacts, TokenKind, admit_caller, mirror_plan, verify_result,
    };
    use crate::entry_mark::{ISSUED_FORM, LoopName, Marks, SidText, marks};
    use crate::refusal::Word;

    const LOGON: u32 = GROUP_ENABLED | GROUP_LOGON_ID;
    const OTHER_USER: &str = "S-1-5-21-1000000001-1000000002-1000000003-1002";

    /// Named change that breaks one rule.
    type Change = fn(&mut TokenFacts);

    fn sid(text: &str) -> SidText {
        SidText::parse(text).expect("SID")
    }

    fn group(text: &str, attributes: u32) -> GroupFact {
        GroupFact {
            sid: sid(text),
            attributes,
        }
    }

    fn token(groups: Vec<GroupFact>, privileges: Vec<u64>, integrity: u32) -> TokenFacts {
        let user = sid("S-1-5-21-1000000001-1000000002-1000000003-1001");
        TokenFacts {
            user: user.clone(),
            user_deny_only: false,
            groups,
            privileges,
            logon_session: 1,
            logon_type: Some(2),
            session: 1,
            integrity,
            mandatory_policy: 1,
            elevated: false,
            elevation: Elevation::Limited,
            app_container: false,
            restricting_sids: 0,
            ui_access: false,
            children_forbidden: false,
            kind: TokenKind::Primary,
            owner: user,
            default_access: None,
        }
    }

    /// A fresh administrator token at high integrity shrinks to the caller, whose
    /// open default access list is not copied.
    /// ´test:unit:mirror-plan-removes-what-the-caller-lacks´
    #[test]
    fn mirror_plan_removes_what_the_caller_lacks() {
        let logon = GROUP_ENABLED | GROUP_LOGON_ID;
        let caller = token(
            vec![
                group("S-1-1-0", GROUP_ENABLED),
                group(ADMINISTRATORS, GROUP_DENY_ONLY),
                group("S-1-5-5-0-100", logon),
            ],
            vec![23],
            INTEGRITY_MEDIUM,
        );
        let loop_name = LoopName::parse("example-loop").expect("loop");
        let marks = marks(ISSUED_FORM, &caller.user, &loop_name, None);
        let fresh = token(
            vec![
                group("S-1-1-0", GROUP_ENABLED),
                group(ADMINISTRATORS, GROUP_ENABLED),
                group("S-1-5-2", GROUP_ENABLED),
                group("S-1-5-5-0-100", logon),
                group("S-1-5-5-0-200", logon),
                group(marks.loop_mark.as_str(), GROUP_ENABLED),
            ],
            vec![20, 23],
            0x3000,
        );
        let plan = mirror_plan(&caller, &fresh, &marks);
        assert_eq!(plan.disable, [sid(ADMINISTRATORS), sid("S-1-5-2")]);
        assert_eq!(plan.delete_privileges, [20]);
        assert_eq!(plan.integrity, INTEGRITY_MEDIUM);
        assert_eq!(plan.owner, caller.user);
        let access: Vec<_> = plan
            .default_access
            .iter()
            .map(|grant| (grant.sid.as_str(), grant.mask))
            .collect();
        assert_eq!(
            access,
            [
                (caller.user.as_str(), FULL_ACCESS),
                (SYSTEM, FULL_ACCESS),
                ("S-1-5-5-0-100", READ_ACCESS),
            ]
        );
    }

    fn ordinary_caller() -> TokenFacts {
        token(
            vec![
                group("S-1-1-0", GROUP_ENABLED),
                group("S-1-5-4", GROUP_ENABLED),
                group(ADMINISTRATORS, GROUP_DENY_ONLY),
                group("S-1-5-5-0-100", LOGON),
            ],
            vec![23],
            INTEGRITY_MEDIUM,
        )
    }

    fn marks_of(caller: &TokenFacts) -> Marks {
        let name = LoopName::parse("example-loop").expect("loop");
        marks(ISSUED_FORM, &caller.user, &name, None)
    }

    /// Logon token of an administrator at high integrity with every addition.
    fn fresh_token(marks: &Marks) -> TokenFacts {
        let mut fresh = token(
            vec![
                group("S-1-1-0", GROUP_ENABLED),
                group(ADMINISTRATORS, GROUP_ENABLED),
                group("S-1-5-2", GROUP_ENABLED),
                group("S-1-5-5-0-100", LOGON),
                group("S-1-5-5-0-200", LOGON),
                group(marks.loop_mark.as_str(), GROUP_ENABLED),
            ],
            vec![20, 23],
            0x3000,
        );
        fresh.session = 0;
        fresh.owner = sid(ADMINISTRATORS);
        fresh.kind = TokenKind::Impersonation;
        fresh
    }

    /// The token that the system makes of `fresh` when it follows the plan.
    fn follow(plan: MirrorPlan, mut fresh: TokenFacts) -> TokenFacts {
        for group in &mut fresh.groups {
            if plan.disable.contains(&group.sid) {
                group.attributes = GROUP_DENY_ONLY;
            }
        }
        fresh
            .privileges
            .retain(|privilege| !plan.delete_privileges.contains(privilege));
        TokenFacts {
            integrity: plan.integrity,
            mandatory_policy: plan.mandatory_policy,
            session: plan.session,
            owner: plan.owner,
            default_access: Some(plan.default_access),
            kind: TokenKind::Primary,
            ..fresh
        }
    }

    fn admission(pipe: &TokenFacts, process: &TokenFacts) -> Option<Word> {
        let owners = [
            sid("S-1-5-21-1000000001-1000000002-1000000003-1001"),
            sid(OTHER_USER),
        ];
        admit_caller(pipe, process, &owners)
            .err()
            .map(|refusal| refusal.word)
    }

    /// Each rule of one token refuses a breach at the pipe token alone and at the
    /// process token alone.
    /// ´test:unit:caller-rules-hold-at-both-tokens´
    #[test]
    fn caller_rules_hold_at_both_tokens() {
        let good = ordinary_caller();
        let mut pipe = good.clone();
        pipe.kind = TokenKind::Impersonation;
        pipe.logon_type = None;
        assert_eq!(admission(&pipe, &good), None);
        let changes: &[(Word, Change)] = &[
            (Word::CallerNotOwner, |token| token.user = sid(SYSTEM)),
            (Word::CallerIntegrity, |token| token.integrity = 0x1000),
            (Word::CallerIntegrity, |token| token.integrity = 0x2100),
            (Word::CallerContained, |token| {
                token.app_container = true;
                token.integrity = 0x1000;
            }),
            (Word::CallerRestricted, |token| token.restricting_sids = 1),
            (Word::CallerRestricted, |token| token.user_deny_only = true),
            (Word::CallerRestricted, |token| {
                token.children_forbidden = true;
            }),
            (Word::CallerElevated, |token| {
                token.elevated = true;
                token.integrity = 0x3000;
            }),
            (Word::CallerElevated, |token| {
                token.elevation = Elevation::Full;
            }),
            (Word::CallerEntered, |token| {
                let mark = marks_of(token).loop_mark;
                token.groups.push(group(mark.as_str(), GROUP_DENY_ONLY));
            }),
            (Word::CallerSession, |token| token.session = 0),
            (Word::CallerLogonType, |token| token.logon_type = Some(3)),
            (Word::CallerLogonType, |token| token.logon_type = Some(9)),
        ];
        for (index, (word, change)) in changes.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad);
            assert_eq!(admission(&bad, &good), Some(*word), "pipe {index}");
            assert_eq!(admission(&good, &bad), Some(*word), "process {index}");
        }
        let mut unread = good.clone();
        unread.logon_type = None;
        assert_eq!(admission(&good, &unread), Some(Word::CallerNotAttested));
    }

    /// ´test:unit:process-token-is-bound-to-the-pipe-token´
    #[test]
    fn process_token_is_bound_to_the_pipe_token() {
        let good = ordinary_caller();
        let mut reordered = good.clone();
        reordered.groups.reverse();
        assert_eq!(admission(&good, &reordered), None);
        let changes: &[Change] = &[
            |token| token.user = sid(OTHER_USER),
            |token| token.logon_session = 2,
            |token| token.session = 2,
            |token| token.elevation = Elevation::Default,
            |token| token.groups[0].attributes = 0,
            |token| token.groups[0].attributes = GROUP_DENY_ONLY,
            |token| drop(token.groups.remove(0)),
            |token| token.privileges.push(33),
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut other = good.clone();
            change(&mut other);
            for (pipe, process) in [(&good, &other), (&other, &good)] {
                assert_eq!(
                    admission(pipe, process),
                    Some(Word::CallerProcessMismatch),
                    "{index}"
                );
            }
        }
    }

    /// ´test:unit:followed-plan-breaks-no-condition´
    #[test]
    fn followed_plan_breaks_no_condition() {
        let caller = ordinary_caller();
        let marks = marks_of(&caller);
        let fresh = fresh_token(&marks);
        assert_eq!(
            verify_result(&caller, &fresh, &marks),
            [
                Breach::N2,
                Breach::N4,
                Breach::N6,
                Breach::N7,
                Breach::N8,
                Breach::N13,
                Breach::N14,
                Breach::N16,
            ]
        );
        let result = follow(mirror_plan(&caller, &fresh, &marks), fresh);
        assert_eq!(verify_result(&caller, &result, &marks), [] as [Breach; 0]);
    }

    /// The groups are those of the measured caller at the local console; an invented SID
    /// stands for its one group without a known name.
    /// ´claim:entry:exactly-the-four-measured-groups-may-be-absent´
    /// ´test:unit:measured-groups-may-be-absent-and-no-other´
    #[test]
    fn measured_groups_may_be_absent_and_no_other() {
        const ABSENT: [&str; 4] = ["S-1-5-4", "S-1-2-1", "S-1-2-0", "S-1-5-64-36"];
        const UNNAMED: &str = "S-1-5-21-1000000001-1000000002-1000000003-2001";
        const REMOTE: &str = "S-1-5-14";
        // Everyone, users, authenticated users, this organization, local account.
        let kept = [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-5-15",
            "S-1-5-113",
            UNNAMED,
        ];
        assert_eq!(ABSENT_ALLOWED, ABSENT);
        let active = |sids: &[&str]| {
            sids.iter()
                .map(|sid| group(sid, GROUP_ENABLED))
                .collect::<Vec<_>>()
        };
        let mut caller = ordinary_caller();
        caller.groups = [active(&kept), active(&ABSENT)].concat();
        caller.groups.extend([
            group(ADMINISTRATORS, GROUP_DENY_ONLY),
            group("S-1-5-114", GROUP_DENY_ONLY),
            group("S-1-5-5-0-100", LOGON),
        ]);
        let marks = marks_of(&caller);
        let mut fresh = fresh_token(&marks);
        fresh.groups = [
            active(&kept),
            active(&[ADMINISTRATORS, "S-1-5-114", "S-1-5-2", "S-1-5-64-10"]),
            active(&[marks.loop_mark.as_str()]),
        ]
        .concat();
        fresh.groups.push(group("S-1-5-5-0-100", LOGON));
        let result = follow(mirror_plan(&caller, &fresh, &marks), fresh);
        assert_eq!(verify_result(&caller, &result, &marks), [] as [Breach; 0]);

        for missing in kept {
            let mut lacking = result.clone();
            lacking.groups.retain(|group| group.sid.as_str() != missing);
            assert_eq!(
                verify_result(&caller, &lacking, &marks),
                [Breach::N15],
                "{missing}"
            );
        }
        // The group of a remote session is unmeasured and stays required.
        caller.groups.push(group(REMOTE, GROUP_ENABLED));
        assert_eq!(verify_result(&caller, &result, &marks), [Breach::N15]);
        let mut remote = result;
        remote.groups.push(group(REMOTE, GROUP_ENABLED));
        assert_eq!(verify_result(&caller, &remote, &marks), [] as [Breach; 0]);
    }

    /// ´test:unit:each-condition-reports-its-own-breach´
    #[test]
    fn each_condition_reports_its_own_breach() {
        let caller = ordinary_caller();
        let marks = marks_of(&caller);
        let fresh = fresh_token(&marks);
        let good = follow(mirror_plan(&caller, &fresh, &marks), fresh);
        let changes: &[(Breach, Change)] = &[
            (Breach::N1, |token| token.user = sid(OTHER_USER)),
            (Breach::N1, |token| token.user_deny_only = true),
            (Breach::N2, |token| token.kind = TokenKind::Impersonation),
            (Breach::N3, |token| token.elevated = true),
            (Breach::N3, |token| token.elevation = Elevation::Full),
            (Breach::N4, |token| {
                token.groups.push(group("S-1-5-6", GROUP_ENABLED));
            }),
            // The process could enable the group.
            (Breach::N4, |token| token.groups.push(group("S-1-5-6", 0))),
            // A second logon SID beside the own one.
            (Breach::N4, |token| {
                token.groups.push(group("S-1-5-5-0-300", LOGON));
            }),
            // The logon attribute alone makes no group a logon SID.
            (Breach::N4, |token| {
                token.groups.push(group("S-1-5-32-551", LOGON));
            }),
            (Breach::N5, |token| {
                let unknown = "S-1-5-21-1-2-3-2918273645";
                token.groups.push(group(unknown, GROUP_DENY_ONLY));
            }),
            (Breach::N5, |token| drop(token.groups.pop())),
            (Breach::N6, |token| token.privileges.push(20)),
            (Breach::N7, |token| token.integrity = 0x3000),
            (Breach::N8, |token| token.session = 0),
            (Breach::N9, |token| token.app_container = true),
            (Breach::N9, |token| token.restricting_sids = 1),
            (Breach::N10, |token| token.mandatory_policy = 2),
            (Breach::N11, |token| {
                token
                    .groups
                    .retain(|group| group.sid.as_str() != "S-1-5-5-0-100");
            }),
            (Breach::N12, |token| token.ui_access = true),
            (Breach::N13, |token| token.owner = sid(ADMINISTRATORS)),
            (Breach::N14, |token| {
                token
                    .groups
                    .retain(|group| group.sid.as_str() != ADMINISTRATORS);
            }),
            (Breach::N15, |token| {
                token.groups.retain(|group| group.sid.as_str() != "S-1-1-0");
            }),
            (Breach::N16, |token| token.default_access = None),
            (Breach::N16, |token| {
                token.default_access.as_mut().expect("list").reverse();
            }),
        ];
        for (index, (breach, change)) in changes.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad);
            assert_eq!(verify_result(&caller, &bad, &marks), [*breach], "{index}");
        }
        for breach in Breach::ALL {
            assert!(changes.iter().any(|(tested, _)| tested == breach));
        }
        let mut active = good;
        active.groups.push(group(ADMINISTRATORS, GROUP_ENABLED));
        assert_eq!(
            verify_result(&caller, &active, &marks),
            [Breach::N4, Breach::N14]
        );
        let mut detached = caller;
        detached.groups.retain(|group| !group.is_logon());
        let result = follow(mirror_plan(&detached, &active, &marks), active);
        assert!(verify_result(&detached, &result, &marks).contains(&Breach::N11));
    }
}
