//! An observed blocking point and its final request guard answer different questions.
//! An incomplete replay never makes a missing owner or a changed statement current.

use super::{
    ActivityFocusSource, ActivityIndex, ActivityLock, ActivityRequestFocus, BlockingClosureDescription,
    BlockingClosureStatus, ChainAnswer, ChainMember, LockedObject, NativeSessionDetails, RequestPoint, RequestSession,
    RequestWork, all_observed, chain::answers_question,
};
use crate::{
    ActivitySnapshotDescription, DiagnosticEvidenceRef, NativeReadContext, request_work::FocusedRequestOutcome,
};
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
    /// The others of the chain that the question named.
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ChainMember<Row>>>", optional)]
    pub chain: Vec<ChainMember<Row>>,
    /// What the rows of the question had named. It doesn't need the chain to be there still.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ChainAnswer>>", optional)]
    pub answers: Vec<ChainAnswer>,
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
    pub detail: Detail,
}

impl<Row, Detail> NativeBlockingRead<Row, Detail> {
    pub fn receipt<Actor>(
        &self,
        focus: ActivityRequestFocus<Actor>,
        chain: Vec<ChainMember<Actor>>,
    ) -> ActivityBlockingFocusResult<Actor> {
        ActivityBlockingFocusResult {
            focus,
            chain,
            answers: self.answers.clone(),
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

    /// The bounded traversal finished and the request still named the original statement when rechecked.
    pub fn settled(&self) -> bool {
        self.request_end == BlockingRequestState::SameStatement
            && self.closure.status == BlockingClosureStatus::Observed
    }
}

impl<N, L> ActivityBlockingFocusResult<RequestPoint<N, L>> {
    /// The rows of the poll that the question named, and the receipt of each.
    pub fn asked(&self) -> impl Iterator<Item = (&RequestPoint<N, L>, &DiagnosticEvidenceRef)> {
        let own = (&self.focus.original, &self.focus.parent);
        std::iter::once(own).chain(self.chain.iter().map(|member| (&member.original, &member.parent)))
    }

    /// What the read brought back for this row of a poll. The same session can have run something else in another poll.
    pub fn answer_about(&self, row: &RequestPoint<N, L>) -> Option<&ChainAnswer>
    where
        N: NativeSessionDetails,
    {
        let was_asked = self.asked().any(|(asked, _)| asked.shows_the_same_work(row));
        was_asked.then(|| self.answers.iter().find(|answer| answer.key == row.key))?
    }

    /// The texts of what this row ran. The same statement has the same text, whichever session ran it.
    pub fn texts_for(&self, row: &RequestPoint<N, L>) -> Option<&ChainAnswer>
    where
        N: NativeSessionDetails,
    {
        let work = row.work();
        let runs_the_same = |asked: &&RequestPoint<N, L>| work != RequestWork::Unnamed && asked.work() == work;
        let mut same = self.asked().map(|(asked, _)| asked).filter(runs_the_same);
        self.answer_about(row).or_else(|| same.find_map(|asked| self.answer_about(asked)))
    }

    /// The name of what somebody in the question waited for. Everybody who waits for the same thing gets it from there.
    pub fn object_behind(&self, resource: &ObservedWaitResource) -> Option<&LockedObject> {
        let waited = |row: &RequestPoint<N, L>| {
            row.wait.as_ref().is_some_and(|wait| wait.identified_resources.contains(resource))
        };
        let mut keys = self.asked().filter(|(row, _)| waited(row)).map(|(row, _)| &row.key);
        keys.find_map(|key| self.answers.iter().find(|answer| answer.key == *key)?.waited_for.as_ref())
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
            && self.focus.accepts_chain(&self.chain)
            && answers_question(&self.answers, self.asked().map(|(row, _)| row))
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
    },
}

impl<N: RequestSession, L: ActivityLock> ActivityBlockingFocusResult<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Serialize,
{
    /// A focused observation exposes its own closure and binding. The parent stays behind its opaque key.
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
        })
    }
}
