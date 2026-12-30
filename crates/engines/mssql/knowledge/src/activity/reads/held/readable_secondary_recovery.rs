//! A selected local AG secondary retains redo/blocker endpoints without user-workload execution or a new pool.
use super::ActivityReader;
use super::participants;
use super::participants::RequestState;
use crate::local_source::Context;
use crate::replication::recovery::RecoveryRead;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::text_query::ReadBinding;
use culprit_protocol::{CollectionStop, LocalResourceReadScope};
mod declared;
pub mod redo;
pub use declared::ReadableSecondaryRecovery;

fn validate_native(owner: &Context) -> Result<()> {
    if !crate::replication::permits_local_recovery(
        owner.activity.edition,
        owner.activity.major,
        owner.activity.writable,
    ) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    owner.require_server()?;
    owner.require_other_logins()?;
    if !owner.is_qualified() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_readable_secondary_recovery(
        &mut self,
        original: RequestOrigin<'_>,
        execution: &LocalResourceReadScope,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<RecoveryRead> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        if let Some(profile) = profile {
            profile.ensure_active()?;
        }
        let before = Box::new(Box::pin(Context::read(&mut self.io, &self.host, self.port)).await?);
        validate_native(&before)?;
        let initial = before.completed(&before)?;
        if !execution.matches_context(&initial) || !original.matches_scope(&initial) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = profile {
            profile.bind_native(&initial, self.io.connection_generation())?;
        }
        let first =
            Box::pin(participants::selected_check(&mut self.io, original.actor, before.activity.writable)).await?;
        let recorded = original.recorded_statement()?;
        let state = first.selector_state(original.actor, recorded);
        let (left, right, end) = if state == RequestState::SameStatement {
            let left = Box::pin(redo::read(
                &mut self.io,
                &before,
                &original.actor.session,
                self.options.budget.max_snapshot_rows as usize,
                &mut self.unread,
                &mut self.hidden,
            ))
            .await?;
            let right = Box::pin(redo::read(
                &mut self.io,
                &before,
                &original.actor.session,
                self.options.budget.max_snapshot_rows as usize,
                &mut self.unread,
                &mut self.hidden,
            ))
            .await?;
            let end =
                Box::pin(participants::selected_check(&mut self.io, original.actor, before.activity.writable)).await?;
            (Some(left), Some(right), Some(end))
        } else {
            (None, None, None)
        };
        let after = Box::new(Box::pin(before.recheck(&mut self.io, &self.host, self.port)).await?);
        validate_native(&after)?;
        let context = before.completed(&after)?;
        if !before.same_source(&after)
            || !execution.matches_context(&context)
            || self.io.connection_generation() != before.connection_generation()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = profile {
            profile.verify_final(&context, self.io.connection_generation())?;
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
        Ok(RecoveryRead {
            context,
            focus: Box::new(original.into_owned()),
            observed_at: first.at.clone(),
            checked_until: end.as_ref().map_or(first.at.clone(), |end| end.at.clone()),
            binding,
            membership,
            request_end,
            before: left,
            after: right,
        })
    }
}

#[cfg(test)]
mod tests;
