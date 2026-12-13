//! Frozen paging reuses the Activity reader, selected-frame owner and canonical blocking interpretation.
use crate::SourceReadMetrics;
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::NativeRead,
};
use culprit_model::Result;
use culprit_mssql_knowledge::activity::blocking::{BlockingLookup, BlockingRead};
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

// One SET + two three-query boxed authority bounds + one Activity frame + at most one batched current
// SQL enrichment + one exact original participant check. Only a selected schema-lock victim adds two
// bounded native endpoint snapshots on this same held reader; ordinary blocking still uses at most ten.
const MAX_BLOCKING_QUERIES: u32 = 12;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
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
            crate::activity::open_profiled_collection(pool, options, host, port, approval.guard().clone())?
        }
        None => crate::activity::open_collection(pool, options, host, port)?,
    };
    Ok(Box::new(BlockingReader { reader, lookup, original: None, profile }))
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
        let read = self
            .reader
            .capture_focused_blocking_with_profile(
                &self.lookup,
                self.profile.as_ref().map(crate::activity::ActivityApproval::binding).as_ref(),
            )
            .await?;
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
        self.reader.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

#[cfg(test)]
mod tests;
