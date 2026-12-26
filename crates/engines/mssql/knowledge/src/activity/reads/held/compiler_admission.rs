//! Reuse the original native owner, request decoder and SQL guard before reading independent gateway context.
use super::participants::{Check, RequestState};
use super::{ActivityFrame, ActivityReader, RequestLocator, database_context, invalid_data};
use crate::request_work::asked_texts::AskedTexts;
use crate::request_work::compiler::{
    CompilerLookup, CompilerRead, CompilerWaiterObservation, Gateway, MAX_FOCUSED_COMPILER_GATEWAYS,
};
use crate::session::{SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::identity::FocusedRequestMembership;
use culprit_model::{Error, ErrorCode, Result, SharedResourceIdentity};
use culprit_protocol::activity::{ActivityWaitClass, MissingReason};
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_focused_compiler_admission(
        &mut self,
        lookup: &CompilerLookup,
    ) -> Result<(crate::local_source::Context, CompilerRead)> {
        let origin = lookup.origin.as_origin();
        if RequestLocator::of(origin.work()).is_none() {
            return Err(invalid_data());
        }
        if origin.database_writable.is_none() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let owner = database_context::initial(self).await?;
        owner.require_server()?;
        if !owner.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if !crate::request_work::compiler::gateways_available(
            Some(owner.activity.major),
            owner.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
        ) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                culprit_model::t!("provider.mssql.compiler_gateways.unavailable_version"),
            ));
        }
        super::participants::matches_owner(origin, &lookup.epoch, &owner)?;
        let shared = lookup.shared.as_ref().map(|(resource, partition)| (resource, partition));
        let target = shared_target(&owner, shared)?;
        let mut waiter = None;
        let membership;
        let texts;
        {
            let session = native_id(&origin.actor.session.id)?;
            let request = native_id(&origin.actor.request.as_ref().ok_or_else(invalid_data)?.id)?;
            let mut frame = self
                .read_frame(
                    &super::page_targets::focused_observation(
                        self.options.identity,
                        self.request_page_server_read_capability,
                    ),
                    vec![SqlParameter::Integer(1), SqlParameter::Integer(session), SqlParameter::Integer(request)],
                )
                .await?;
            if !owner.matches_frame(&frame.context) || frame.records.len() > 1 {
                return Err(CollectionStop::SourceChanged.error());
            }
            let current = frame.records.first().map(|record| Check::from_record(record, &frame.context.at));
            membership = match current
                .as_ref()
                .map(|check| check.verified_state(origin.actor, origin.work(), lookup.query_hash.as_deref()))
            {
                Some(RequestState::SameStatement)
                    if frame.records[0]
                        .facts
                        .wait
                        .as_ref()
                        .is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission)) =>
                {
                    FocusedRequestMembership::Observed
                }
                Some(RequestState::Unverified | RequestState::Changed) => FocusedRequestMembership::Unavailable,
                _ => FocusedRequestMembership::NotObserved,
            };
            texts = self.read_waiters(&mut frame, lookup, membership == FocusedRequestMembership::Observed).await?;
            if membership == FocusedRequestMembership::Observed {
                let at = frame.context.at.clone();
                let record = frame.records.into_iter().next().ok_or_else(invalid_data)?;
                let observed = CompilerWaiterObservation { observed_at: at, request: record.into_redacted_point() };
                observed.key()?;
                waiter = Some(observed);
            }
        }
        let mut gateway_failure = None;
        let mut gateways = Vec::new();
        if membership == FocusedRequestMembership::Observed {
            let limit = (self.options.budget.max_snapshot_rows as usize)
                .saturating_sub(usize::from(waiter.is_some()))
                .min(MAX_FOCUSED_COMPILER_GATEWAYS);
            match crate::request_work::compiler::reads::read(&mut self.io, limit).await {
                Ok(rows) => gateways = rows.iter().map(Gateway::sample).collect::<Result<Vec<_>>>()?,
                Err(error) if stops_remaining_reads(&error) => return Err(error),
                Err(error) => gateway_failure = Some(error),
            }
        }
        let after = database_context::recheck(self, &owner).await?;
        if !owner.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        super::participants::matches_owner(origin, &lookup.epoch, &after)?;
        let mut context = owner.completed(&after)?;
        context.target = target;
        if let Some((_, partition)) = shared {
            context.partition = partition.clone();
        }
        Ok((owner, CompilerRead { context, membership, waiter, gateways, gateway_failure, texts }))
    }

    /// What everybody ran who waited to compile, and the request itself if it still waits. SQL Server can name those who
    /// have gone on as well. It's one query for all of them.
    async fn read_waiters(
        &mut self,
        frame: &mut ActivityFrame,
        lookup: &CompilerLookup,
        still_waits: bool,
    ) -> Result<Option<AskedTexts>> {
        let connection = self.connection_generation();
        let shown = still_waits.then(|| lookup.origin.as_origin().actor.clone()).into_iter().collect();
        let (answers, failed) = self.read_every_text(frame, &shown, lookup.ran.as_deref().unwrap_or_default()).await?;
        // The gateways and the last look at the server need the same session.
        if failed == Some(MissingReason::NotInTime) && !self.still_holds(connection) {
            return Err(CollectionStop::TimedOut.error());
        }
        let answers = answers.into_iter().map(|(_, answer)| answer).collect();
        Ok(lookup.ran.as_ref().map(|_| AskedTexts::new(answers, failed)))
    }

    pub async fn verify_compiler_admission(&mut self, owner: &crate::local_source::Context) -> Result<bool> {
        let after = database_context::recheck(self, owner).await?;
        Ok(owner.same_source(&after))
    }
}

fn shared_target(
    owner: &crate::local_source::Context,
    shared: Option<(&SharedResourceIdentity, &SourcePartition)>,
) -> Result<CollectionTarget> {
    let Some((resource, expected)) = shared else { return Ok(owner.activity.database.clone().into()) };
    let instance = owner.instance.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let current = SourcePartition::InstanceLocal {
        member: Some(instance.identity.clone()),
        epoch: Some(instance.capture_epoch()?),
    };
    if instance.identity != *resource || current != *expected {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(CollectionTarget::Shared(resource.clone()))
}

fn native_id(value: &str) -> Result<i64> {
    let id = value.parse::<u32>().map_err(|_| invalid_data())?;
    if id.to_string() != value || id > i32::MAX as u32 {
        return Err(invalid_data());
    }
    Ok(i64::from(id))
}

#[cfg(test)]
mod tests;
