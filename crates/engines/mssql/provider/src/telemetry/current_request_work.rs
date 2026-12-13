//! Existing focused selection, one FrozenSource and one held Activity reader; no ordinary scan work changes.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::original::{MAX_CURRENT_REQUEST_WORK_PLAN_BYTES, NativeCurrentWorkRead};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    request_work::{MAX_CURRENT_REQUEST_WORK_SQL_BYTES, NativeRequestOrigin},
};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;
const MAX_READER_QUERIES: u32 = 10;
const MAX_QUERIES: u32 = MAX_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: 1,
        page_rows: 1,
        max_sql_bytes: requested.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32),
        max_plan_bytes: requested.max_plan_bytes.min(MAX_CURRENT_REQUEST_WORK_PLAN_BYTES as u32),
        statement_timeout_ms: requested.statement_timeout_ms.min(1000),
        total_timeout_ms: requested.total_timeout_ms.min(5000),
        ..requested.clone()
    }
}
pub type CurrentWorkCapture = Box<dyn NativeFrozenCapture<Frame = NativeCurrentWorkRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    origin: NativeRequestOrigin,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<CurrentWorkCapture> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *budget {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(Reader { activity: reader, origin, observed: false }))
}

struct Reader<R> {
    activity: ActivityReader<R>,
    origin: NativeRequestOrigin,
    observed: bool,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for Reader<R> {
    type Frame = NativeCurrentWorkRead;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<Self::Frame> {
        let captured = self.activity.read_current_request_work(self.origin.as_origin()).await?;
        self.observed = true;
        Ok(captured)
    }
    async fn verify(&mut self) -> Result<bool> {
        // The acquired point includes the final same-session authority check. It requires no further dispatch.
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.activity.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.activity.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.activity.close().await
    }
}
#[cfg(test)]
pub(super) mod tests;
