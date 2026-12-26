//! An observed blocking point and its final request guard answer different questions.
//! An incomplete replay never makes a missing owner or a changed statement current.

use super::{
    ActivityFocusSource, ActivityIndex, ActivityKey, ActivityLock, ActivityRequestFocus, AnswerPart, AskedChain,
    BlockingClosureDescription, BlockingClosureStatus, ChainAnswer, HeldLock, LockTaker, LockedObject, MissingPart,
    MissingReason, NativeSessionDetails, RequestPoint, RequestSession, WorkKind, WorkName, all_observed,
    chain::{are_valid, is_zero},
    missing_parts,
};
use crate::{ActivitySnapshotDescription, NativeReadContext, request_work::FocusedRequestOutcome};
use culprit_model::{
    ActivityScopeBasis, ObservationBounds,
    error::ErrorCode,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityBlockingFocusResult<Row> {
    pub focus: ActivityRequestFocus<Row>,
    /// How many others of the chain the question had no room for. Those that it named stand in the request.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[ts(as = "Option<u32>", optional)]
    pub left_out: u32,
    /// What the server said about those whom the question named. It doesn't need the chain to be there still.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ChainAnswer>>", optional)]
    pub answers: Vec<ChainAnswer>,
    /// The parts that it asked for and didn't get. Who waited for whom doesn't depend on them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<MissingPart>>", optional)]
    pub missing: Vec<MissingPart>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    /// Final request guard, separate from the earlier native point and from incident recovery.
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
}

/// The native lookup and its last statement guard travel with the exact observed participants.
/// Each engine keeps its companion evidence until the host binds the original request.
pub struct NativeBlockingRead<Row, Detail = ()> {
    pub frame: super::ActivityFrame<Row>,
    pub outcome: FocusedRequestOutcome,
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
    pub answers: Vec<ChainAnswer>,
    pub missing: Vec<MissingPart>,
    pub detail: Detail,
}

impl<Row, Detail> NativeBlockingRead<Row, Detail> {
    pub fn receipt<N: RequestSession, L: ActivityLock>(
        &self,
        focus: ActivityRequestFocus<RequestPoint<N, L>>,
        chain: &AskedChain,
    ) -> ActivityBlockingFocusResult<RequestPoint<N, L>> {
        ActivityBlockingFocusResult {
            answers: focus.sort_answers(chain, self.answers.clone()),
            left_out: chain.left_out,
            missing: self.missing.clone(),
            focus,
            binding: self.outcome.binding,
            membership: self.outcome.membership,
            request_end: self.request_end,
            closure: self.closure.clone(),
        }
    }
}

impl<Row> ActivityBlockingFocusResult<Row> {
    pub fn observed_locally(&self, context: &NativeReadContext) -> bool {
        self.binding == FocusedRequestBinding::Matched
            && self.membership == FocusedRequestMembership::Observed
            && context.has_qualified_local_owner()
    }

    pub fn has_visible_point(&self, context: &NativeReadContext, snapshot: &ActivitySnapshotDescription) -> bool {
        self.observed_locally(context) && snapshot.coverage.error_code != Some(ErrorCode::PermissionDenied)
    }

    /// Another try can still bring a part that ran out of time. One that the server refuses stays missing.
    pub fn ran_out_of_time(&self) -> bool {
        self.missing.iter().any(|part| part.reason == MissingReason::NotInTime)
    }

    /// Who waits for whom is always there. This is about what stands with each of them.
    pub fn has_gaps_in_the_chain(&self) -> bool {
        self.missing.iter().any(|one| matches!(one.part, AnswerPart::Locks | AnswerPart::Statements))
    }

    /// The bounded traversal finished and the request still named the original statement when rechecked.
    pub fn settled(&self) -> bool {
        self.request_end == BlockingRequestState::SameStatement
            && self.closure.status == BlockingClosureStatus::Observed
    }
}

impl<N, L> ActivityBlockingFocusResult<RequestPoint<N, L>> {
    /// What the server said about this row of a poll. The same session can have run something else in another poll.
    pub fn answer_about(&self, row: &RequestPoint<N, L>) -> Option<&ChainAnswer>
    where
        N: NativeSessionDetails,
    {
        let name = Some(row.work_name()?);
        self.answers.iter().find(|answer| answer.key == row.key && answer.ran == name)
    }

    /// The texts of what this row ran. The same statement has the same text, whichever session ran it.
    pub fn texts_for(&self, row: &RequestPoint<N, L>) -> Option<&ChainAnswer>
    where
        N: NativeSessionDetails,
    {
        let name = row.work_name()?;
        let is_shared = name.kind != WorkKind::LastRequest;
        let mut same = self.answers.iter().filter(|answer| answer.ran.as_ref() == Some(&name));
        self.answer_about(row).or_else(|| same.find(|_| is_shared))
    }

    /// The name of what somebody in the question waited for. Everybody who waits for the same thing gets it from there.
    pub fn object_behind(&self, resource: &ObservedWaitResource) -> Option<&LockedObject> {
        self.answers.iter().filter_map(|answer| answer.waited_for.as_ref()).find(|object| object.resource == *resource)
    }

    /// Whether one of those who had this lock changed the object itself. `None` if nobody listed the locks.
    pub fn is_being_changed(&self, resource: &ObservedWaitResource) -> Option<bool> {
        let held = self.answers.iter().filter_map(|answer| answer.held.as_ref());
        let modes = held.filter(|held| held.resource == *resource).filter_map(|held| held.mode.as_ref());
        modes.map(|mode| mode.changes_object).reduce(|one, other| one || other)
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityBlockingFocusResult<RequestPoint<N, L>> {
    pub fn is_valid_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.focus.is_blocking_focus()
            && are_valid(&self.answers)
            && missing_parts::are_valid(&self.missing)
            && snapshot.is_valid()
            && !snapshot.coverage.complete_scope
            && self.closure.is_valid()
            && snapshot.observations <= self.closure.max_participants
            && self.binding != FocusedRequestBinding::Independent
            && ObservationBounds::new(&self.focus.original_observed_at, &snapshot.observed_from).is_some()
            && match self.membership {
                FocusedRequestMembership::Observed => {
                    snapshot.observations > 0
                        && self.request_end != BlockingRequestState::NotRead
                        && matches!(
                            self.binding,
                            FocusedRequestBinding::Matched | FocusedRequestBinding::UnverifiedOriginalScope
                        )
                }
                FocusedRequestMembership::NotObserved | FocusedRequestMembership::Unavailable => {
                    snapshot.observations == 0
                        && self.closure.status == BlockingClosureStatus::NotRead
                        && self.request_end == BlockingRequestState::NotRead
                }
            }
            && (!matches!(
                self.binding,
                FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged
            ) || self.membership == FocusedRequestMembership::NotObserved)
    }

    /// Partition validation must not recurse through the enclosing source's validation methods.
    pub fn is_valid_source(&self, source: &impl ActivityFocusSource, snapshot: &ActivitySnapshotDescription) -> bool {
        let outcome = FocusedRequestOutcome { binding: self.binding, membership: self.membership };
        self.is_valid_header(snapshot)
            && outcome.fits_context(Some(self.focus.request_origin()), &snapshot.context(source))
    }

    pub fn accepts_row(&self, row: &RequestPoint<N, L>) -> bool {
        row.is_valid()
            && self.membership == FocusedRequestMembership::Observed
            && if row.key == self.focus.original.key {
                self.focus.original.work().goes_on_as(row.work())
                    && self.focus.target.database().is_some_and(|database| {
                        matches!(row.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
                            && row.database.as_deref() == Some(database.database.as_str())
                    })
            } else {
                true
            }
    }

    /// The index has already checked unique request identities and session-generation authority.
    /// A complete read cannot introduce unrelated actors or lose the original waiter.
    pub fn accepts_observations(&self, index: &ActivityIndex<'_, RequestPoint<N, L>>, read_complete: bool) -> bool {
        let rows = index.by_key();
        if rows.values().any(|row| !self.accepts_row(row)) {
            return false;
        }
        if !read_complete {
            return true;
        }
        match self.membership {
            FocusedRequestMembership::Observed => {
                let key = &self.focus.original.key;
                rows.contains_key(key) && all_observed(std::slice::from_ref(key), index).len() == rows.len()
            }
            _ => rows.is_empty(),
        }
    }
}

impl<N: RequestSession, L: ActivityLock> crate::source_observation::BlockingReceipt
    for ActivityBlockingFocusResult<RequestPoint<N, L>>
where
    ActivityRequestFocus<RequestPoint<N, L>>: Serialize,
{
    fn focus_key(&self) -> culprit_model::Result<String> {
        self.focus.key()
    }

    fn accepts_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.is_valid_header(snapshot)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicBlocking<'a> {
    FocusedBlockingContext {
        snapshot: &'a ActivitySnapshotDescription,
        focus_key: String,
        binding: FocusedRequestBinding,
        membership: FocusedRequestMembership,
        request_end: BlockingRequestState,
        closure: &'a BlockingClosureDescription,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        locks: Vec<PublicLock<'a>>,
    },
}

/// What the server said about the lock of a session that was in the way. A confirmed statement rests on it, so whoever has
/// the incident can look it up. The texts stand in the incident.
#[derive(Serialize)]
struct PublicLock<'a> {
    key: &'a ActivityKey,
    ran: &'a Option<WorkName>,
    lock: &'a LockTaker,
    held: &'a Option<HeldLock>,
}

impl<'a> PublicLock<'a> {
    fn of(answer: &'a ChainAnswer) -> Option<Self> {
        let ChainAnswer { key, ran, lock, held, .. } = answer;
        lock.as_ref().map(|lock| Self { key, ran, lock, held })
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityBlockingFocusResult<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Serialize,
{
    /// A focused observation exposes its own closure and binding, and what it was told about locks. The parent stays behind its opaque key.
    pub fn published_context<'a>(
        &'a self,
        snapshot: &'a ActivitySnapshotDescription,
    ) -> culprit_model::Result<impl Serialize + 'a> {
        Ok(PublicBlocking::FocusedBlockingContext {
            snapshot,
            focus_key: self.focus.key()?,
            binding: self.binding,
            membership: self.membership,
            request_end: self.request_end,
            closure: &self.closure,
            locks: self.answers.iter().filter_map(PublicLock::of).collect(),
        })
    }
}
