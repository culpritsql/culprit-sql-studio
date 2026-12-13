//! Manual/source-question acquisition only. Official-driver cancellation qualification is not asserted.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::replication::recovery::RecoveryRead;
use culprit_protocol::{
    CollectionBudget, LocalResourceReadScope, MAX_BLOCKING_PARTICIPANTS, NativeReadContext, SourceShutdown,
    request_work::NativeRequestOrigin,
};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;
const MAX_QUERIES: u32 = 15; // local Context3+3, actor1+1, selected AG layout/row2+2, redo1+1, SET1
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_PAGE_BYTES: u32 = 64 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut value = requested.clone();
    value.max_queries = value.max_queries.min(MAX_QUERIES);
    value.max_snapshot_rows = value.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
    value.page_rows = value.page_rows.min(value.max_snapshot_rows);
    value.statement_timeout_ms = value.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    value.total_timeout_ms = value.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    value.total_bytes = value.total_bytes.min(MAX_TOTAL_BYTES);
    value.page_bytes = value.page_bytes.min(MAX_PAGE_BYTES).min(value.total_bytes);
    value
}
pub type RecoveryCapture = Box<dyn NativeFrozenCapture<Frame = RecoveryRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    selection: (NativeRequestOrigin, LocalResourceReadScope),
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<RecoveryCapture> {
    let budget = bounded_budget(requested);
    budget.validate()?;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = &profile {
        if options.budget != *requested {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard.clone())?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(Reader { reader, selection, proof: None, profile }))
}

struct Reader<R> {
    reader: ActivityReader<R>,
    selection: (NativeRequestOrigin, LocalResourceReadScope),
    proof: Option<(NativeReadContext, Option<u64>)>,
    profile: Option<NativeProfileGuard>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for Reader<R> {
    type Frame = RecoveryRead;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<RecoveryRead> {
        let captured = Box::pin(self.reader.read_readable_secondary_recovery(
            self.selection.0.as_origin(),
            &self.selection.1,
            self.profile.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding),
        ))
        .await?;
        self.proof = Some((captured.context.clone(), self.reader.connection_generation()));
        Ok(captured)
    }
    async fn verify(&mut self) -> Result<bool> {
        let (context, generation) = self.proof.as_ref().ok_or_else(invalid_data)?;
        let current = self.reader.connection_generation();
        if let Some(profile) = &self.profile {
            profile.verify_final(context, current)?;
        }
        Ok(generation.is_some() && *generation == current)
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
