//! What a follow-up asks about the others in a chain, and what it brings back.
//!
//! A chain is often gone before anybody can look at it again. A server that names a statement by a handle still knows its
//! text then. So the question says what the poll had named, and the answer belongs to that and never to what the same
//! sessions run by now.
//!
//! The rows themselves stay in the poll. A question and its answer are described in one file of limited size, so both have
//! a limit here, and what doesn't fit is counted.
use super::{
    ActivityLock, ActivityRequestFocus, ActivityWaitOwner, ChainAnswers, MissingPart, NameLookup, NativeSessionDetails,
    RequestCode, RequestPoint, RequestSession, RequestWork, WorkKind, WorkName,
};
use crate::derived_diagnosis::{participants::DerivedUnproven, valid_derived_utc};
use culprit_model::{
    ActivityKey, NativeIdentity, OriginalDigest,
    derived_diagnosis::{DerivedLockBasis, DerivedObjectKind},
    identity::valid_activity_label,
    plan::{DefinitionPayload, PayloadUnavailable},
    request_code::CodeIdentity,
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod room;
pub use room::{MAX_ANSWER_BYTES, MAX_CHAIN_BYTES};

/// Each one costs a text. The request that the question is about is one of them.
pub const MAX_CHAIN_MEMBERS: usize = 12;
/// More than the longest name with its schema.
const MAX_NAME_BYTES: usize = 1024;

/// The others of a chain, those first whose answer matters most.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct AskedChain {
    pub members: Vec<ChainMember>,
    /// A later read can skip exact statements already saved for the same request. These are
    /// hints for the reader, never evidence of a text, a participant or an active wait.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    #[ts(as = "Option<Vec<OriginalDigest>>", optional)]
    pub saved_texts: BTreeSet<OriginalDigest>,
    /// How many more the question would have named if it had room for them.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[ts(as = "Option<u32>", optional)]
    pub left_out: u32,
}

/// What the poll had recorded of one session, as far as the server can be asked about it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChainMember {
    pub key: ActivityKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<NativeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<CodeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_hash: Option<String>,
    /// Only for a session that ran nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_request: Option<EndedRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub transaction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wait: Option<AskedWait>,
}

/// When a request began and ended, as the server writes it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EndedRequest {
    pub began: String,
    pub ended: String,
}

/// What a session of the chain waited for, and for whom.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct AskedWait {
    /// `None` if the server didn't say whether it is a lock.
    pub for_lock: Option<bool>,
    pub native_type: Option<String>,
    pub resources: Vec<ObservedWaitResource>,
    pub owners: Vec<ActivityWaitOwner>,
}

/// What the server still knew about one row of the poll.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChainAnswer {
    pub key: ActivityKey,
    /// What the poll had seen it run. `None` if the server had named nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ran: Option<WorkName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_hash: Option<String>,
    /// The text of the statement that ran. It is missing if the row named only a batch or a procedure, and not collected if
    /// the rows of this read show it already.
    pub statement: DefinitionPayload,
    /// The batch or procedure around it, or the last one of a session that ran nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<RequestCode>,
    /// Only for the end of a chain. `None` if nobody asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub lock: Option<LockTaker>,
    /// The lock of this row that was in the way of the others, if this reading saw that it still had it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub held: Option<HeldLock>,
    /// What this row waited for, if the server has a name for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waited_for: Option<LockedObject>,
    /// How a person finds that name if it's missing. A login may not see it, and the server doesn't say so.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub object_lookup: Option<NameLookup>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeldLock {
    /// When the server showed it. The poll was earlier.
    pub seen_at: String,
    /// The transaction that had the lock. The poll and this reading both saw it, so the reading counts for the poll too.
    pub transaction: String,
    /// As a row that waited for it names it.
    pub resource: ObservedWaitResource,
    /// `None` if the server didn't list its locks.
    pub mode: Option<HeldLockMode>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeldLockMode {
    pub native: String,
    /// The owner of the engine knows this mode as the one of a session that changes the object itself, and not its rows.
    pub changes_object: bool,
}

/// The table, index or procedure behind a lock. The server gave this name when it was asked, and not when somebody waited.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LockedObject {
    /// The lock, as the poll had recorded it.
    pub resource: ObservedWaitResource,
    pub name: String,
    pub index: Option<String>,
    pub kind: Option<DerivedObjectKind>,
    pub seen_at: String,
}

/// Whether what a row had named took the lock that the others wait for, as far as the server shows it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum LockTaker {
    /// The statement did, and it still ran.
    Statement {
        basis: DerivedLockBasis,
    },
    /// Everything says that the statement did, but something else of the session can have the lock, such as a cursor.
    ProbablyStatement,
    /// The session ran nothing. One of the statements of its last request took the lock.
    LastRequest {
        basis: DerivedLockBasis,
    },
    /// The session ran nothing, and its transaction began before its last request. That request changes the object whose
    /// lock the others wait for. An earlier one of the transaction can have taken the lock as well.
    LastRequestChangesObject,
    Unknown {
        reason: DerivedUnproven,
    },
}

impl HeldLock {
    fn is_valid(&self) -> bool {
        valid_derived_utc(&self.seen_at)
            && is_name(&self.transaction)
            && self.resource.is_valid()
            && self.mode.as_ref().is_none_or(|mode| is_name(&mode.native))
    }
}

impl LockedObject {
    fn is_valid(&self) -> bool {
        self.resource.is_valid()
            && is_name(&self.name)
            && self.index.as_deref().is_none_or(is_name)
            && valid_derived_utc(&self.seen_at)
    }
}

fn is_name(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_NAME_BYTES
}

/// Never reuse a session ID alone. A handle with different statement offsets or a new
/// transaction on an idle connection identifies different work. An unnamed request costs
/// another lookup rather than hiding a possible statement.
fn text_key(key: &ActivityKey, work: Option<&WorkName>, query_hash: Option<&str>) -> Option<OriginalDigest> {
    let work = work?;
    work.name.for_the_server()?;
    crate::capture_digest(&("chain-text-v1", key, work, query_hash)).ok().map(Into::into)
}

impl ChainMember {
    fn text_key(&self) -> Option<OriginalDigest> {
        text_key(&self.key, self.work_name().as_ref(), self.query_hash.as_deref())
    }

    pub fn of<N: NativeSessionDetails, L: ActivityLock>(row: &RequestPoint<N, L>) -> Self {
        let ended = |(began, ended): (&str, &str)| EndedRequest { began: began.into(), ended: ended.into() };
        Self {
            key: row.key.clone(),
            statement: row.statement_identity.clone(),
            code: row.code_without_a_statement().cloned(),
            query_hash: row.query_hash.clone(),
            last_request: row.last_request().map(ended),
            transaction: row.open_transaction().map(str::to_owned),
            wait: row.wait.as_ref().map(|wait| AskedWait {
                for_lock: row.waiting_on_lock,
                native_type: wait.native_type.clone(),
                resources: wait.identified_resources.clone(),
                owners: wait.owners.clone(),
            }),
        }
    }

    pub fn work(&self) -> RequestWork<'_> {
        RequestWork::new(self.statement.as_ref(), self.code.as_ref())
    }

    pub fn last_request(&self) -> Option<(&str, &str)> {
        self.last_request.as_ref().map(|request| (request.began.as_str(), request.ended.as_str()))
    }

    pub fn work_name(&self) -> Option<WorkName> {
        WorkName::of(self.work(), self.last_request())
    }

    /// The lock that it waited for.
    pub fn lock_wait(&self) -> Option<&AskedWait> {
        self.wait.as_ref().filter(|wait| wait.for_lock == Some(true))
    }

    fn is_valid(&self) -> bool {
        let is_time = |text: &str| valid_activity_label(text);
        self.key.is_valid()
            && self.statement.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.code.as_ref().is_none_or(CodeIdentity::is_valid)
            && self.query_hash.as_deref().is_none_or(valid_activity_label)
            && self.last_request().is_none_or(|(began, ended)| is_time(began) && is_time(ended))
            && self.transaction.as_deref().is_none_or(is_name)
            && self.wait.as_ref().is_none_or(|wait| {
                wait.native_type.as_deref().is_none_or(is_name)
                    && wait.resources.iter().all(ObservedWaitResource::is_valid)
            })
    }
}

impl AskedChain {
    pub const fn none() -> Self {
        Self { members: Vec::new(), left_out: 0, saved_texts: BTreeSet::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.left_out == 0 && self.saved_texts.is_empty()
    }

    /// Keep every member for lock attribution. An optimization never displaces a participant.
    pub fn skip_saved_texts(&mut self, original: &ChainMember, known: &BTreeSet<OriginalDigest>) {
        self.saved_texts.clear();
        if known.is_empty() {
            return;
        }
        let mut room = room::Room::for_chain();
        if !self.members.iter().all(|member| room.takes(member)) {
            return;
        }
        let wanted = std::iter::once(original).chain(&self.members).filter_map(ChainMember::text_key);
        self.saved_texts = wanted.filter(|key| known.contains(key) && room.takes(key)).collect();
    }

    pub fn already_has_text(&self, member: &ChainMember) -> bool {
        !self.saved_texts.is_empty() && member.text_key().is_some_and(|key| self.saved_texts.contains(&key))
    }

    fn names_only_asked_texts(&self, original: &ChainMember) -> bool {
        if self.saved_texts.is_empty() {
            return true;
        }
        if self.saved_texts.len() > self.members.len() + 1 {
            return false;
        }
        let possible = std::iter::once(original).chain(&self.members).filter_map(ChainMember::text_key).collect();
        self.saved_texts.is_subset(&possible)
    }

    /// Takes the first ones for which there is room, and counts the others.
    pub fn of(members: impl IntoIterator<Item = ChainMember>) -> Self {
        let mut chain = Self::default();
        let mut room = room::Room::for_chain();
        for member in members {
            let has_room = chain.left_out == 0 && chain.members.len() + 1 < MAX_CHAIN_MEMBERS && room.takes(&member);
            if has_room {
                chain.members.push(member);
            } else {
                chain.left_out = chain.left_out.saturating_add(1);
            }
        }
        chain
    }
}

impl ChainAnswer {
    pub(crate) fn saved_text_key(&self) -> Option<OriginalDigest> {
        let ran = self.ran.as_ref()?;
        // A surrounding batch does not identify which of its statements ran.
        let saved = match ran.kind {
            WorkKind::Statement => self.statement.is_available(),
            WorkKind::Code | WorkKind::LastRequest => {
                self.code.as_ref().and_then(RequestCode::batch).is_some_and(DefinitionPayload::is_available)
            }
        };
        if !saved {
            return None;
        }
        text_key(&self.key, Some(ran), self.query_hash.as_deref())
    }

    /// Nothing is known yet.
    pub fn about(member: &ChainMember) -> Self {
        Self {
            key: member.key.clone(),
            ran: member.work_name(),
            query_hash: member.query_hash.clone(),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            code: None,
            lock: None,
            held: None,
            waited_for: None,
            object_lookup: None,
        }
    }

    /// Whether it says more than the poll did: a text, the name of a procedure, or what took the lock.
    pub fn is_known(&self) -> bool {
        self.statement.is_available()
            || self.names_lock_taker()
            || self.held.is_some()
            || self.waited_for.is_some()
            || self.code.as_ref().is_some_and(RequestCode::is_known)
    }

    /// Whether it shows that what the row ran took the lock.
    pub fn names_lock_taker(&self) -> bool {
        !matches!(self.lock, None | Some(LockTaker::Unknown { .. }))
    }

    /// Whether it has the SQL of a statement or of a whole batch.
    pub fn has_text(&self) -> bool {
        let batch = self.code.as_ref().and_then(RequestCode::batch);
        self.statement.is_available() || batch.is_some_and(DefinitionPayload::is_available)
    }

    fn is_valid(&self) -> bool {
        let ran = |kind| self.ran.as_ref().is_some_and(|ran| ran.kind == kind);
        let lock_fits = self.lock.as_ref().is_none_or(|lock| match lock {
            LockTaker::Statement { .. } | LockTaker::ProbablyStatement => ran(WorkKind::Statement),
            LockTaker::LastRequest { .. } => ran(WorkKind::LastRequest),
            LockTaker::LastRequestChangesObject => {
                let mode = self.held.as_ref().and_then(|held| held.mode.as_ref());
                ran(WorkKind::LastRequest) && mode.is_some_and(|mode| mode.changes_object)
            }
            LockTaker::Unknown { reason } => reason.is_valid(),
        });
        self.key.is_valid()
            && self.query_hash.as_deref().is_none_or(valid_activity_label)
            && self.statement.is_valid()
            && self.code.as_ref().is_none_or(RequestCode::is_valid)
            && lock_fits
            && self.held.as_ref().map_or(!self.names_lock_taker(), HeldLock::is_valid)
            && self.waited_for.as_ref().is_none_or(LockedObject::is_valid)
            && self.object_lookup.as_ref().is_none_or(|lookup| self.waited_for.is_none() && lookup.is_valid())
    }

    fn is_about(&self, asked: &ChainMember) -> bool {
        let waited_for = |lock: &ObservedWaitResource| {
            asked.lock_wait().is_some_and(|wait| asked.key.request.is_some() && wait.resources.contains(lock))
        };
        self.key == asked.key
            && self.ran == asked.work_name()
            && self.query_hash == asked.query_hash
            // What the server says later counts for the poll only as long as the same transaction has the lock.
            && self.held.as_ref().is_none_or(|held| asked.transaction.as_ref() == Some(&held.transaction))
            && self.waited_for.as_ref().is_none_or(|object| waited_for(&object.resource))
            && (self.object_lookup.is_none() || asked.lock_wait().is_some_and(|_| asked.key.request.is_some()))
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestFocus<RequestPoint<N, L>> {
    /// The question names the request once, and each of the others once.
    pub fn accepts_chain(&self, chain: &AskedChain) -> bool {
        let mut seen = BTreeSet::from([&self.original.key]);
        let mut room = room::Room::for_chain();
        chain.members.len() < MAX_CHAIN_MEMBERS
            && chain.members.iter().all(|member| member.is_valid() && seen.insert(&member.key))
            && chain.members.iter().all(|member| room.takes(member))
            && chain.names_only_asked_texts(&ChainMember::of(&self.original))
            && chain.saved_texts.iter().all(|key| room.takes(key))
    }

    /// The answers in the order of the question, without the texts for which there is no room.
    pub fn take_answers(
        &self,
        chain: &AskedChain,
        answers: Vec<ChainAnswer>,
        missing: Vec<MissingPart>,
    ) -> ChainAnswers {
        let asked: Vec<_> =
            std::iter::once(&self.original.key).chain(chain.members.iter().map(|one| &one.key)).collect();
        ChainAnswers { left_out: chain.left_out, answers: room::share(answers, &asked), missing }
    }

    /// Every answer is about somebody in the question, and there is one for each at most.
    pub fn is_answered_by(&self, chain: &AskedChain, said: &ChainAnswers) -> bool {
        let own = ChainMember::of(&self.original);
        let asked =
            |answer: &ChainAnswer| std::iter::once(&own).chain(&chain.members).any(|member| answer.is_about(member));
        chain.left_out == said.left_out && are_valid(&said.answers) && said.answers.iter().all(asked)
    }
}

/// Without the question, only the answers themselves can be checked.
pub(super) fn are_valid(answers: &[ChainAnswer]) -> bool {
    let mut seen = BTreeSet::new();
    answers.iter().all(|answer| answer.is_valid() && seen.insert(&answer.key)) && room::has_room_for(answers)
}

pub(super) fn is_zero(count: &u32) -> bool {
    *count == 0
}

#[cfg(test)]
mod tests;
