//! Frozen paging reuses the Activity reader, selected-frame owner and canonical blocking interpretation.
use crate::SourceReadMetrics;
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::NativeRead,
};
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource};
use culprit_core::{Result, telemetry::*};
use culprit_mssql_knowledge::activity::blocking::{BlockingLookup, BlockingRead};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

type BlockingSource = FrozenSource<BoundFrozenReader<BlockingRead, SourceReadMetrics>>;

// One SET + two three-query boxed authority bounds + one Activity frame + at most one batched current
// SQL enrichment + one exact original participant check. Only a selected schema-lock victim adds two
// bounded native endpoint snapshots on this same held reader; ordinary blocking still uses at most ten.
const MAX_BLOCKING_QUERIES: u32 = 12;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = super::activity::bounded_budget(requested);
    budget.max_queries = requested.max_queries.min(MAX_BLOCKING_QUERIES);
    budget
}
pub(super) fn source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let options = ReadOptions { budget: request.budget.clone(), identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::open_collection(pool, options, host, port)?;
    Ok(Box::new(from_reader_with_profile(reader, &request, None)?))
}
pub(super) fn profile_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
    if bounded_budget(&request.budget) != request.budget {
        return Err(crate::read::invalid_data());
    }
    let profile = culprit_core::read_adapter::SourceProfileGuard::new(request, admission)?;
    let options = ReadOptions { budget: request.budget.clone(), identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::open_profiled_collection(pool, options, host, port, profile.clone())?;
    Ok(Box::new(from_reader_with_profile(reader, request, Some(profile))?))
}
#[cfg(test)]
fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
) -> Result<BlockingSource> {
    from_reader_with_profile(reader, request, None)
}

fn from_reader_with_profile<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<BlockingSource> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let lookup = culprit_core::facts::mssql::blocking_lookup(focus)?;
    let native = BlockingReader { reader, lookup, original: None, profile };
    let bound = BoundFrozenReader::new(
        Box::new(native),
        |frame, request| {
            let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
                return Err(CollectionStop::InvalidPage.error());
            };
            let observation = culprit_core::facts::mssql::bind_blocking(frame, focus)?;
            if let Err(mismatch) = observation.description.matches_request(request) {
                return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
            }
            Ok(observation)
        },
        |work| ReadWorkMetrics::from_mssql_session(work.client, work.session),
    );
    FrozenSource::new(bound, request)
}

struct BlockingReader<R> {
    reader: ActivityReader<R>,
    lookup: BlockingLookup,
    original: Option<NativeReadContext>,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for BlockingReader<R> {
    type Frame = BlockingRead;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<BlockingRead> {
        let read = self.reader.capture_focused_blocking_with_profile(&self.lookup, self.profile.as_ref()).await?;
        self.original = Some(read.frame.context.clone());
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        let original = self.original.as_ref().ok_or_else(crate::read::invalid_data)?;
        if let Some(profile) = &self.profile {
            profile.verify_final(original, self.reader.connection_generation())?;
        }
        Ok(true)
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
mod native_tests;
#[cfg(test)]
mod tests;
