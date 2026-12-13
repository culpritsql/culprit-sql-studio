//! Selected profiling shares the held Activity/current-work/task/SQL owners and FrozenSource lifecycle.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::{
    execution_profile::{MAX_EXECUTION_PROFILE_ROWS, NativeExecutionFocus, NativeExecutionPoint},
    original::MAX_CURRENT_REQUEST_WORK_PLAN_BYTES,
    workers::MAX_WORKER_TASKS,
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Boxed/MI: initial3 +request2 +tasks2 +layout1 +cache2 +profiles1 +bindings1 +final3 =15 reader calls.
    // Azure: initial2 +the same selected9 +final1 =12. SET is separately reserved exactly once.
    caller.intersection(&CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: (MAX_EXECUTION_PROFILE_ROWS + 4 * MAX_WORKER_TASKS) as u32,
        max_pages: 1,
        page_bytes: 1024 * 1024,
        total_bytes: 4 * 1024 * 1024,
        max_sql_bytes: 4096,
        max_plan_bytes: MAX_CURRENT_REQUEST_WORK_PLAN_BYTES as u32,
        max_queries: 15 + ReadSession::SESSION_SETUP_QUERIES,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
    })
}
pub type ExecutionProfileCapture =
    Box<dyn NativeFrozenCapture<Frame = Box<NativeExecutionPoint>, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    focus: NativeExecutionFocus,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<ExecutionProfileCapture> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *budget {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(Reader { reader, focus, observed: false }))
}

struct Reader<R> {
    reader: ActivityReader<R>,
    focus: NativeExecutionFocus,
    observed: bool,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for Reader<R> {
    type Frame = Box<NativeExecutionPoint>;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<Self::Frame> {
        let captured = self.reader.read_current_execution_profile(&self.focus).await?;
        self.observed = true;
        Ok(captured)
    }
    async fn verify(&mut self) -> Result<bool> {
        // The acquired point includes the final same-session authority check. It requires no further dispatch.
        Ok(self.observed)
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
