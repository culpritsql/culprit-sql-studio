//! Keep the native worker population, participant rechecks and final owner on one held session.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::workers::{
    MAX_WORKER_TASKS, MAX_WORKER_WAITERS, NativeWorkerStarvationPoint, WorkerReadScope,
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: (MAX_WORKER_TASKS + MAX_WORKER_WAITERS) as u32,
        max_pages: 1,
        page_bytes: 1024 * 1024,
        total_bytes: 4 * 1024 * 1024,
        max_sql_bytes: 4096,
        max_queries: 13 + ReadSession::SESSION_SETUP_QUERIES,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..CollectionBudget::default()
    })
}

pub type WorkerCapture = Box<dyn NativeFrozenCapture<Frame = NativeWorkerStarvationPoint, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    expected: WorkerReadScope,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<WorkerCapture> {
    let budget = bounded_budget(requested);
    budget.validate()?;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *requested {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(WorkerReader { reader, expected, observation: None }))
}

struct WorkerReader<R> {
    reader: ActivityReader<R>,
    expected: WorkerReadScope,
    observation: Option<(Context, String)>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for WorkerReader<R> {
    type Frame = NativeWorkerStarvationPoint;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let captured = self.reader.capture_worker_starvation(&self.expected).await?;
        self.observation = Some((captured.owner, captured.point.context.observed_until.clone()));
        Ok(captured.point)
    }
    async fn verify(&mut self) -> Result<bool> {
        let (owner, until) = self.observation.as_ref().ok_or_else(invalid_data)?;
        self.reader.verify_worker_starvation(owner, until).await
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
pub(super) mod tests;
