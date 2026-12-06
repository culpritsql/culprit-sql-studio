//! Frozen paging reuses the Activity reader, selected-frame owner and canonical blocking interpretation.
use crate::SourceReadMetrics;
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::NativeRead,
};
#[cfg(test)]
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource};
use culprit_core::{Result, telemetry::*};
use culprit_mssql_knowledge::activity::blocking::{BlockingLookup, BlockingRead};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

#[cfg(test)]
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
pub type BlockingCapture = Box<dyn NativeFrozenCapture<Frame = BlockingRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: BlockingLookup,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<crate::activity::ActivityApproval>,
) -> Result<BlockingCapture> {
    let budget = bounded_budget(requested);
    if profile.is_some() && budget != *requested {
        return Err(crate::read::invalid_data());
    }
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = match &profile {
        Some(approval) => {
            ActivityReader::open_profiled_collection(pool, options, host, port, approval.guard().clone())?
        }
        None => ActivityReader::open_collection(pool, options, host, port)?,
    };
    Ok(Box::new(BlockingReader { reader, lookup, original: None, profile }))
}
pub(super) fn profile_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    let lookup = culprit_core::facts::mssql::blocking_request(request)?;
    let profile = culprit_core::facts::mssql::activity_read_approval(request, admission, crate::verify_builtin_safety)?;
    let reader = open(pool, lookup, &request.budget, host, port, Some(profile))?;
    Ok(Box::new(culprit_core::facts::mssql::bind_blocking_capture(reader, request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })?))
}
#[cfg(test)]
fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
) -> Result<BlockingSource> {
    from_reader_with_profile(reader, request, None)
}

#[cfg(test)]
fn from_reader_with_profile<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    request: &CollectionRequest,
    profile: Option<crate::activity::ActivityApproval>,
) -> Result<BlockingSource> {
    let lookup = culprit_core::facts::mssql::blocking_request(request)?;
    let native = BlockingReader { reader, lookup, original: None, profile };
    culprit_core::facts::mssql::bind_blocking_capture(Box::new(native), request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })
}

struct BlockingReader<R> {
    reader: ActivityReader<R>,
    lookup: BlockingLookup,
    original: Option<NativeReadContext>,
    profile: Option<crate::activity::ActivityApproval>,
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
            profile.guard().verify_final(original, self.reader.connection_generation())?;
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
