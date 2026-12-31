//! A selected local AG secondary retains redo/blocker endpoints without user-workload execution or a new pool.
use super::ActivityReader;
use super::census_scope::CensusScope;
use super::participants;
use super::participants::RequestState;
use crate::local_source::Context;
use crate::replication::recovery::{MssqlRecoveryEndpoint, RecoveryAnswer, RecoveryRead};
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{ActivityKey, Error, ErrorCode, Result};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::source_read::SourceReadExecutionScope;
use culprit_protocol::text_query::ReadBinding;
use culprit_protocol::{CollectionStop, NativeReadContext};
mod declared;
pub mod redo;
pub use declared::ReadableSecondaryRecovery;

fn validate_native(owner: &Context, scope: &CensusScope) -> Result<()> {
    // On a whole server, each look at the replica says whether the database of the request takes writes.
    let writable = if scope.is_database() { owner.activity.writable } else { Some(false) };
    if !crate::replication::permits_local_recovery(owner.activity.edition, owner.activity.major, writable) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    owner.require_server()?;
    owner.require_other_logins()?;
    owner.require_run()
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_readable_secondary_recovery(
        &mut self,
        original: RequestOrigin<'_>,
        execution: &SourceReadExecutionScope,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<RecoveryAnswer> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        if let Some(profile) = profile {
            profile.ensure_active()?;
        }
        let scope = CensusScope::of_request(&original)?;
        let before = Box::new(Box::pin(Context::read(&mut self.io, &self.host, self.port)).await?);
        validate_native(&before, &scope)?;
        let initial: NativeReadContext = scope.native_context(&before, &before)?;
        if !execution.accepts_answer(&initial, None) || !original.matches_scope(&initial) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = profile {
            profile.bind_native(&initial, self.io.connection_generation())?;
        }
        let first =
            Box::pin(participants::selected_check(&mut self.io, original.actor, before.activity.writable)).await?;
        let recorded = original.recorded_statement()?;
        let database = crate::request_work::decode_statement_identity(recorded).ok_or_else(invalid_data)?.database;
        let state = first.selector_state(original.actor, recorded);
        let (mut left, mut right, mut end) = (None, None, None);
        if state == RequestState::SameStatement {
            left = self.look_at_the_redo((&before, database), original.actor).await?;
            if left.is_some() {
                // It was a secondary a moment ago.
                let last = self.look_at_the_redo((&before, database), original.actor).await?;
                right = Some(last.ok_or_else(|| CollectionStop::SourceChanged.error())?);
                let check = participants::selected_check(&mut self.io, original.actor, before.activity.writable);
                end = Some(Box::pin(check).await?);
            }
        }
        let has_no_replay = state == RequestState::SameStatement && left.is_none();
        let after = Box::new(Box::pin(before.recheck(&mut self.io, &self.host, self.port)).await?);
        validate_native(&after, &scope)?;
        let context = scope.native_context(&before, &after)?;
        if !before.same_source(&after)
            || !execution.accepts_answer(&context, None)
            || self.io.connection_generation() != before.connection_generation()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = profile {
            profile.verify_final(&context, self.io.connection_generation())?;
        }
        if has_no_replay {
            return Ok(RecoveryAnswer::NoSecondary(Box::new(context)));
        }
        let (binding, membership) = match state {
            RequestState::SameStatement => (FocusedRequestBinding::Matched, FocusedRequestMembership::Observed),
            RequestState::Missing => (FocusedRequestBinding::ParticipantMissing, FocusedRequestMembership::NotObserved),
            RequestState::Changed => (FocusedRequestBinding::ParticipantChanged, FocusedRequestMembership::NotObserved),
            RequestState::Unverified => return Err(CollectionStop::SourceUnavailable.error()),
        };
        let request_end = match end.as_ref().map(|end| end.selector_state(original.actor, recorded)) {
            Some(RequestState::SameStatement) => BlockingRequestState::SameStatement,
            Some(RequestState::Missing) => BlockingRequestState::Missing,
            Some(RequestState::Changed) => BlockingRequestState::Changed,
            Some(RequestState::Unverified) => return Err(CollectionStop::SourceUnavailable.error()),
            None => BlockingRequestState::NotRead,
        };
        Ok(RecoveryAnswer::Secondary(Box::new(RecoveryRead {
            context,
            focus: Box::new(original.into_owned()),
            observed_at: first.at.clone(),
            checked_until: end.as_ref().map_or(first.at.clone(), |end| end.at.clone()),
            binding,
            membership,
            request_end,
            before: left,
            after: right,
        })))
    }

    async fn look_at_the_redo(
        &mut self,
        database: (&Context, u32),
        reader: &ActivityKey,
    ) -> Result<Option<Box<MssqlRecoveryEndpoint>>> {
        let limit = self.options.budget.max_snapshot_rows as usize;
        let look = redo::read(&mut self.io, database, &reader.session, limit, &mut self.unread, &mut self.hidden);
        Box::pin(look).await
    }
}

#[cfg(test)]
mod tests;
