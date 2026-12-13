//! One held task reader owns both native authority checks and settlement.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::task_space::TaskSpaceRead;
use culprit_protocol::{CollectionBudget, LocalResourceReadScope, NativeReadContext, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type TaskSpaceCapture = Box<dyn NativeFrozenCapture<Frame = TaskSpaceRead, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::scan::areas::task_space::bounded_budget(requested),
    )
}

pub(crate) fn open(
    pool: Arc<Pool>,
    scope: Option<LocalResourceReadScope>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<TaskSpaceCapture> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if &options.budget != budget {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(TaskSpaceReader::new(reader, scope)))
}

struct TaskSpaceReader<R> {
    reader: ActivityReader<R>,
    scope: Option<LocalResourceReadScope>,
    original: Option<(Context, String)>,
}
impl<R> TaskSpaceReader<R> {
    fn new(reader: ActivityReader<R>, scope: Option<LocalResourceReadScope>) -> Self {
        Self { reader, scope, original: None }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for TaskSpaceReader<R> {
    type Frame = TaskSpaceRead;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<TaskSpaceRead> {
        let captured = match &self.scope {
            Some(scope) => self.reader.capture_task_space_question(scope).await?,
            None => self.reader.capture_task_space_telemetry().await?,
        };
        let snapshot = captured.snapshot;
        let context = NativeReadContext {
            target: captured.context.activity.database.clone().into(),
            partition: captured.context.source_partition()?,
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: captured.context.activity.writable,
        };
        if self.scope.as_ref().is_some_and(|scope| !scope.matches_context(&context)) {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        self.original = Some((captured.context, snapshot.observed_until.clone()));
        Ok(TaskSpaceRead {
            context,
            snapshot,
            complete_scope: !captured.limited && captured.context_complete,
            error_code: captured.context_error_code,
        })
    }
    async fn verify(&mut self) -> Result<bool> {
        let (owner, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        self.reader.verify_task_space_context(owner, until).await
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
