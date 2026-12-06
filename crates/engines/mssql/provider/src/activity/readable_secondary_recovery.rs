//! A selected local AG secondary retains redo/blocker endpoints without user-workload execution or a new pool.
use super::ActivityReader;
use super::participants::{self, RequestState};
#[cfg(test)]
use super::*;
use crate::local_source::Context;
use crate::read::{NativeRead, invalid_data};
use culprit_model::{
    Error, ErrorCode, Result,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_mssql_knowledge::replication::recovery::RecoveryRead;
use culprit_protocol::{CollectionStop, LocalResourceReadScope, request_work::RequestOrigin};
use culprit_read::NativeProfileGuard;
mod redo;

fn validate_native(owner: &Context) -> Result<()> {
    if owner.activity.major != 16 || owner.activity.edition != 3 || owner.activity.writable != Some(false) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !owner.is_qualified() || !owner.database_wide {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}
impl<R: NativeRead> ActivityReader<R> {
    pub(crate) async fn read_readable_secondary_recovery(
        &mut self,
        original: RequestOrigin<'_>,
        execution: &LocalResourceReadScope,
        profile: Option<&NativeProfileGuard>,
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
        if profile.is_some() {
            crate::builtin_safety::verify_readable_secondary_recovery(&before)?;
        }
        let initial = before.completed(&before)?;
        if !execution.matches_context(&initial) || !original.matches_scope(&initial) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = profile {
            profile.bind_native(&initial, self.io.connection_generation())?;
        }
        let first =
            Box::pin(participants::selected_check(&mut self.io, original.actor, before.activity.writable)).await?;
        let state = first.selector_state(original.actor, original.statement_identity);
        let (left, right, end) = if state == RequestState::SameStatement {
            let left = Box::pin(redo::read(
                &mut self.io,
                &before,
                &original.actor.session,
                self.options.budget.max_snapshot_rows as usize,
            ))
            .await?;
            let right = Box::pin(redo::read(
                &mut self.io,
                &before,
                &original.actor.session,
                self.options.budget.max_snapshot_rows as usize,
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
        let request_end = match end.as_ref().map(|end| end.selector_state(original.actor, original.statement_identity))
        {
            Some(RequestState::SameStatement) => BlockingRequestState::SameStatement,
            Some(RequestState::Missing) => BlockingRequestState::Missing,
            Some(RequestState::Changed) => BlockingRequestState::Changed,
            Some(RequestState::Unverified) => return Err(CollectionStop::SourceUnavailable.error()),
            None => BlockingRequestState::NotRead,
        };
        Ok(RecoveryRead {
            context,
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
impl<R: NativeRead> ActivityReader<R> {
    pub(crate) async fn capture_readable_secondary_recovery(
        &mut self,
        focus: &culprit_core::telemetry::SourceReadFocus,
        execution: &culprit_core::telemetry::SourceReadExecutionScope,
    ) -> Result<culprit_core::telemetry::MssqlReadableSecondaryRecoveryPoint> {
        use culprit_core::facts::mssql::{bind_recovery_point, recovery_origin};
        use culprit_core::telemetry::SourceReadExecutionScope;
        let original = focus.readable_secondary_request().ok_or_else(invalid_data)?;
        let SourceReadExecutionScope::Local(scope) = execution else { return Err(invalid_data()) };
        let read = self.read_readable_secondary_recovery(recovery_origin(original)?.as_origin(), scope, None).await?;
        bind_recovery_point(read, original)
    }
}
#[cfg(test)]
pub(crate) mod tests;
