//! A focused closure reuses the held Activity reader; selected native details keep its original lifecycle.
use super::capture::{CompletedActivityFrame, PendingActivityFrame};
use super::census_scope::CensusScope;
use super::participants::RequestState;
use super::{
    ActivityBaseline, ActivityFrame, ActivityReader, ActivityRecord, RequestLocator, SqlServerSession, participants,
};
use crate::activity::{MssqlActivityPoint, reads::ActivityContext};
use crate::session::missing_reason;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{
    ActivityKey, NativeActivityIdentity, ObservationBounds, Result, StateSourceCoverage, coverage::WhyPartial,
};
use culprit_protocol::activity::{
    ActivityBlockingStatus, ActivityWaitOwner, AnswerPart, BlockingClosureDescription, BlockingClosureStatus,
    BlockingContextSelection, ChainAnswer, ChainMember, MAX_ACTIVITY_LOCK_RESOURCES, MAX_BLOCKING_DEPTH, MissingPart,
    MissingReason, RequestWork,
};
use culprit_protocol::{CollectionBudget, CollectionStop, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS};
use std::collections::BTreeSet;

mod declared;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod last_change;
mod locked_objects;
pub mod metadata_locks;
pub mod output_context;
mod recall;
mod takers;
pub use declared::BlockingChain;
pub use locked_objects::WantedName;
pub use recall::RecordedWork;
pub use takers::ChainEnd;

pub use crate::activity::blocking::SOURCE;
use crate::activity::blocking::{BlockingLookup, BlockingRead};
use culprit_protocol::request_work::FocusedRequestOutcome;
pub(super) use recall::LARGEST_TEXT;

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_focused_blocking_with_profile(
        &mut self,
        focus: &BlockingLookup,
        profile: Option<&super::ActivityApproval>,
    ) -> Result<BlockingRead> {
        if !RequestLocator::accepts(focus.origin.as_origin().work()) {
            return Err(invalid());
        }
        // The chain can lead through every database that the poll saw.
        self.select_census_scope(CensusScope::of_request(&focus.origin.as_origin())?);
        let mut pending = match profile {
            Some(profile) => PendingActivityFrame::begin_profiled_blocking(self, focus, profile).await?,
            None => PendingActivityFrame::begin_blocking(self, focus).await?,
        };
        // Only a complete list of everybody proves that the request is gone. Whoever has no row here isn't missing from it.
        pending.require_complete()?;
        let connection_generation = pending.native_authority()?.connection_generation();
        self.require_blocking_connection(connection_generation)?;
        let selected = if focus.waits_for_lock {
            BlockingSelection::from_poll(&pending.baseline, focus, &self.options.budget)?
        } else {
            BlockingSelection::of_nobody(&self.options.budget)
        };
        selected.restrict(&mut pending);
        let origin = focus.origin.as_origin();
        let locks = if origin.work() != RequestWork::Unnamed
            && selected.observed()
            && selected.context.closure.status == BlockingClosureStatus::Observed
        {
            metadata_locks::Selection::for_wait(
                pending.native_authority()?,
                &pending.baseline.frame,
                origin.actor,
                &self.options.budget,
            )
        } else {
            None
        };
        let check = if selected.observed() {
            self.check_blocking_request(&pending.baseline.frame, focus).await?
        } else {
            FinalRequestCheck { state: BlockingRequestState::NotRead, at: None }
        };
        self.require_blocking_connection(connection_generation)?;
        let mut completed = pending.finish(self).await?;
        require_the_same_source(&completed, focus, &check)?;
        // Who waited for whom is complete and checked from here on. Everything after it only adds a part.
        let is_shown = selected.observed() && selected.context.closure.status != BlockingClosureStatus::NotRead;
        let shown = if is_shown { selected.context.keys.clone() } else { BTreeSet::new() };
        let answer = self.answer_about_the_chain(focus, &mut completed, &shown, locks).await?;
        Ok(finish_observation(completed, selected, check, answer))
    }

    /// The sessions may be gone or may run something else by now. What the poll saw is still known by its name.
    ///
    /// Read the exact SQL first. Lock details and names may be unavailable even when the chain is proved.
    async fn answer_about_the_chain(
        &mut self,
        focus: &BlockingLookup,
        completed: &mut CompletedActivityFrame,
        shown: &BTreeSet<ActivityKey>,
        locks: Option<metadata_locks::Selection>,
    ) -> Result<(Vec<ChainAnswer>, Vec<MissingPart>)> {
        let mut missing = Vec::new();
        let connection = self.connection_generation();
        // Without the session that read the chain, nobody knows whether another one reaches the same server.
        let gone = |reader: &Self, failed: Option<MissingReason>| failed.filter(|_| !reader.still_holds(connection));
        let mut note = |part, failed: Option<MissingReason>| {
            missing.extend(failed.map(|reason| MissingPart { part, reason }));
        };
        let (mut answers, failed) = self.read_texts(&mut completed.frame, shown, &focus.recorded).await?;
        note(AnswerPart::Statements, failed);
        let mut gone_before = gone(self, failed);
        let failed = self.find_lock_takers(&focus.ends, gone_before, &mut answers).await?;
        note(AnswerPart::LockTaker, failed);
        gone_before = gone_before.or(gone(self, failed));
        let failed = self.name_locked_objects(&focus.locks, gone_before, &mut answers).await?;
        note(AnswerPart::ObjectName, failed);
        // The more locks the server holds, the longer their list takes. If it runs out of time and the session is lost with it,
        // nothing else is left to ask.
        if let Some(locks) = locks {
            let failed = match gone_before.or(gone(self, failed)) {
                Some(reason) => Some(reason),
                None => locks.attach_to(self, completed).await.err().map(missing_reason).transpose()?,
            };
            note(AnswerPart::Locks, failed);
        }
        last_change::name_last_changes(&focus.ends, &mut answers);
        Ok((answers, missing))
    }
    fn require_blocking_connection(&self, original: Option<u64>) -> Result<()> {
        if self.connection_generation() != original {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    async fn check_blocking_request(
        &mut self,
        frame: &ActivityFrame,
        focus: &BlockingLookup,
    ) -> Result<FinalRequestCheck> {
        let origin = focus.origin.as_origin();
        let ordinal = frame.records.iter().position(|row| row.facts.key == *origin.actor).ok_or_else(invalid)?;
        let checks = self.request_participants(frame, &[ordinal]).await?;
        let check = checks.get(&ordinal).ok_or_else(invalid)?;
        let state = match check.verified_state(origin.actor, origin.work(), focus.query_hash.as_deref()) {
            RequestState::SameStatement => BlockingRequestState::SameStatement,
            RequestState::Missing => BlockingRequestState::Missing,
            RequestState::Changed => BlockingRequestState::Changed,
            RequestState::Unverified => return Err(CollectionStop::SourceUnavailable.error()),
        };
        Ok(FinalRequestCheck { state, at: Some(check.at.clone()) })
    }
}
fn answer_for<'a>(answers: &'a mut Vec<ChainAnswer>, asked: &ChainMember) -> &'a mut ChainAnswer {
    let known = answers.iter().position(|answer| answer.key == asked.key);
    let at = known.unwrap_or_else(|| {
        answers.push(ChainAnswer::about(asked));
        answers.len() - 1
    });
    &mut answers[at]
}
struct FinalRequestCheck {
    state: BlockingRequestState,
    at: Option<String>,
}
struct BlockingSelection {
    binding: FocusedRequestBinding,
    context: BlockingContextSelection,
}
impl BlockingSelection {
    /// The same server answers, and no session was read there.
    fn of_nobody(budget: &CollectionBudget) -> Self {
        let context = not_read(BTreeSet::new(), budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS));
        Self { binding: FocusedRequestBinding::Matched, context }
    }

    fn from_poll(poll: &ActivityBaseline, focus: &BlockingLookup, budget: &CollectionBudget) -> Result<Self> {
        let (frame, left_out) = (&poll.frame, &poll.left_out);
        let actor = focus.origin.as_origin().actor;
        let binding = binding(focus, &frame.records)?;
        let max_participants = budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
        let context = if binding == FocusedRequestBinding::Matched {
            let current = frame.records.iter().find(|row| row.facts.key == *actor).ok_or_else(invalid)?;
            let roots = BTreeSet::from([actor.clone()]);
            if current.facts.waiting_on_lock == Some(true) {
                let facts = || frame.records.iter().map(|record| &record.facts);
                let mut context = culprit_protocol::activity::bounded_context_for(facts(), &roots, max_participants)?;
                // One of them began to wait while the poll read its details, and this read doesn't have whom it waits for.
                let goes_on = |row: &MssqlActivityPoint| {
                    row.blocking_status == ActivityBlockingStatus::Unknown && context.keys.contains(&row.key)
                };
                // By now one of them waits for a session that had no part in the chain before. Or the chain has more sessions
                // than this read may have rows.
                let waits_for_an_unread_one = |row: &MssqlActivityPoint| {
                    let mut owners =
                        row.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session);
                    context.keys.contains(&row.key)
                        && owners.any(|owner| owner.id.parse().is_ok_and(|number| left_out.contains(&number)))
                };
                if context.closure.status == BlockingClosureStatus::Observed {
                    if facts().any(waits_for_an_unread_one) {
                        context.closure.status = BlockingClosureStatus::ParticipantLimit;
                    } else if facts().any(goes_on) {
                        context.closure.status = BlockingClosureStatus::DepthLimit;
                    }
                }
                context.closure.missing =
                    context.closure.is_limited().then(|| missing_from_chain(poll, &context.keys)).flatten();
                context
            } else {
                not_read(roots, max_participants)
            }
        } else {
            not_read(BTreeSet::new(), max_participants)
        };
        Ok(Self { binding, context })
    }
    fn observed(&self) -> bool {
        self.binding == FocusedRequestBinding::Matched && !self.context.keys.is_empty()
    }
    fn restrict(&self, pending: &mut PendingActivityFrame) {
        pending.baseline.frame.records.retain(|row| self.context.keys.contains(&row.facts.key));
        let records = &pending.baseline.frame.records;
        let unread = pending.baseline.coverage.unread_transactions.take().filter(|_| !records.is_empty());
        pending.baseline.coverage = asked_for(records.len() as u32)
            .with_unread_counts(crate::row::unread_counts(records.iter().map(|record| &record.unread)))
            .with_unread_transactions(unread);
        if self.context.closure.is_limited() {
            pending.baseline.coverage.stopped = Some(CollectionStop::RowLimit);
        }
    }
}
/// The answer to a question about one blocked session. It never claims to have seen everybody.
pub(super) fn asked_for(records: u32) -> StateSourceCoverage {
    StateSourceCoverage::partial(SOURCE.into(), records, WhyPartial::OnlyAsked)
}
fn require_the_same_source(
    completed: &CompletedActivityFrame,
    focus: &BlockingLookup,
    check: &FinalRequestCheck,
) -> Result<()> {
    let context = completed.action_context.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if !focus.origin.as_origin().matches_scope(context)
        || check.at.as_deref().is_some_and(|at| {
            ObservationBounds::new(&completed.frame.context.at, at).is_none()
                || ObservationBounds::new(at, &context.observed_until).is_none()
        })
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
fn finish_observation(
    completed: CompletedActivityFrame,
    selected: BlockingSelection,
    check: FinalRequestCheck,
    (answers, missing): (Vec<ChainAnswer>, Vec<MissingPart>),
) -> BlockingRead {
    let membership =
        if selected.observed() { FocusedRequestMembership::Observed } else { FocusedRequestMembership::NotObserved };
    BlockingRead {
        frame: culprit_protocol::activity::ActivityFrame {
            context: completed.context,
            snapshot: completed.snapshot,
            rows: super::census::redacted_points(completed.frame.records),
        },
        outcome: FocusedRequestOutcome { binding: selected.binding, membership },
        request_end: check.state,
        closure: selected.context.closure,
        answers,
        missing,
        detail: (),
    }
}
/// What the read can add to the census of requests.
pub(super) enum BlockingScope {
    /// The output of the other sessions.
    Instance,
    /// A database of Azure SQL Database shows its own requests only.
    AzureDatabase,
}

impl BlockingScope {
    pub(super) fn resolve(authority: &crate::local_source::Context, focus: &BlockingLookup) -> Result<Self> {
        let activity = &authority.activity;
        let origin = focus.origin.as_origin();
        // Only a database is a primary or a copy of it. A server has databases of both kinds.
        if CensusScope::of_request(&origin)?.is_database() && activity.writable.is_none() {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        authority.require_run()?;
        if !authority.database_wide {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        participants::matches_owner(origin, focus.epoch.as_deref(), authority)?;
        let azure = activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
        Ok(if azure { Self::AzureDatabase } else { Self::Instance })
    }

    /// The columns of this list were checked on one edition and version only.
    fn shows_schema_locks(activity: &ActivityContext) -> bool {
        crate::platform::qualified_enterprise_2022(activity.edition, activity.major) && activity.replica_id.is_none()
    }
}
fn binding(focus: &BlockingLookup, rows: &[ActivityRecord]) -> Result<FocusedRequestBinding> {
    let origin = focus.origin.as_origin();
    let original_request = origin.actor.request.as_ref().ok_or_else(invalid)?;
    let mut candidates = rows.iter().filter(|row| {
        row.facts.key.session.id == origin.actor.session.id
            && row.facts.key.request.as_ref().is_some_and(|request| request.id == original_request.id)
    });
    let current = candidates.next();
    if current.is_some_and(|row| !row.can_identify_session()) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if candidates.next().is_some() {
        return Err(invalid());
    }
    Ok(match current {
        None => FocusedRequestBinding::ParticipantMissing,
        Some(row) if row.facts.key == *origin.actor && origin.work().goes_on_as(row.facts.work()) => {
            FocusedRequestBinding::Matched
        }
        Some(_) => FocusedRequestBinding::ParticipantChanged,
    })
}
/// How many sessions of the chain are not shown. Nobody knows if one of those shown waits for a session that had no part in
/// the chain when everybody was listed, because it is another chain by now.
fn missing_from_chain(poll: &ActivityBaseline, shown: &BTreeSet<ActivityKey>) -> Option<u32> {
    let number = |session: &NativeActivityIdentity| session.id.parse().ok();
    let mut missing = poll.chain.clone();
    for row in poll.frame.records.iter().map(|record| &record.facts).filter(|row| shown.contains(&row.key)) {
        let mut owners = row.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session);
        if owners.any(|owner| number(&owner).is_some_and(|owner| !poll.chain.contains(&owner))) {
            return None;
        }
        missing.remove(&number(&row.key.session)?);
    }
    u32::try_from(missing.len()).ok().filter(|missing| *missing > 0)
}
fn not_read(keys: BTreeSet<ActivityKey>, max_participants: u32) -> BlockingContextSelection {
    BlockingContextSelection {
        keys,
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::NotRead,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants,
            missing: None,
        },
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod crowd_tests;
#[cfg(test)]
mod parts_tests;
#[cfg(test)]
mod tests;
