//! Held request-memory readers keep generation checks, guarded enrichment and the final authority read on one session.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::{ObservationBounds, Result};
use culprit_mssql_knowledge::request_work::memory::capture::{GrantLookup, GrantRead};
use culprit_protocol::{CollectionBudget, CollectionStop, LocalResourceReadScope, NativeReadContext, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type GrantCapture = Box<dyn NativeFrozenCapture<Frame = GrantRead, Work = SourceReadMetrics>>;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::request_memory::bounded_budget(requested))
}
fn read_options(requested: &CollectionBudget) -> ReadOptions {
    ReadOptions { budget: bounded_budget(requested), identity: IdentityDetail::Endpoint }
}

pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: Option<GrantLookup>,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<GrantCapture> {
    let options = read_options(requested);
    let reader = if let Some(guard) = profile {
        if options.budget != *requested {
            return Err(invalid_data());
        }
        ActivityReader::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        ActivityReader::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(GrantReader::new(reader, lookup)))
}

struct GrantReader<R> {
    reader: ActivityReader<R>,
    lookup: Option<GrantLookup>,
    owner: Option<crate::local_source::Context>,
    output_context: Option<NativeReadContext>,
}
impl<R> GrantReader<R> {
    fn new(reader: ActivityReader<R>, lookup: Option<GrantLookup>) -> Self {
        Self { reader, lookup, owner: None, output_context: None }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for GrantReader<R> {
    type Frame = GrantRead;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<GrantRead> {
        let (captured, participants) = match &self.lookup {
            Some(lookup) => {
                let (capture, selected) = Box::pin(self.reader.capture_grant_participants(lookup)).await?;
                (capture, Some(selected))
            }
            None => (self.reader.capture_memory().await?, None),
        };
        let observed_from =
            if participants.is_some() { captured.owner.activity.at.clone() } else { captured.context.at.clone() };
        let context = NativeReadContext {
            target: captured.owner.activity.database.clone().into(),
            partition: captured.owner.source_partition()?,
            database_writable: captured.owner.activity.writable,
            observed_from,
            observed_until: captured.context.at,
        };
        if self.lookup.as_ref().is_some_and(|lookup| lookup.execution.is_some()) {
            self.output_context = Some(context.clone());
        }
        self.owner = Some(captured.owner);
        Ok(GrantRead { context, complete_scope: captured.complete_scope, participants, grants: captured.observations })
    }
    async fn verify(&mut self) -> Result<bool> {
        match self.reader.verify_memory_context(self.owner.as_ref().ok_or_else(invalid_data)?).await {
            Ok(current) => match &self.output_context {
                Some(original) => Ok(LocalResourceReadScope::from_context(original)?.matches_context(&current)
                    && ObservationBounds::new(&original.observed_until, &current.observed_until).is_some()),
                None => Ok(true),
            },
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

#[cfg(test)]
use culprit_core::telemetry::*;
#[cfg(test)]
type MemorySource = culprit_core::read_adapter::FrozenSource<
    culprit_core::read_adapter::BoundFrozenReader<GrantRead, SourceReadMetrics>,
>;
#[cfg(test)]
fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
) -> Result<MemorySource> {
    let lookup = culprit_core::facts::mssql::grant_request(request)?;
    let native = Box::new(GrantReader::new(reader, lookup));
    culprit_core::facts::mssql::bind_grant_capture(native, request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod focused_tests;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod profile_tests;

#[cfg(test)]
mod output_tests;
