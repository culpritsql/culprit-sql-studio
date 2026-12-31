//! Current statement and execution profile reads complete their authority checks during acquisition.
use super::{ActivityReader, HeldRequest, SqlServerSession};
use crate::request_work::{
    execution_profile::{ExecutionProfileRead, MAX_EXECUTION_PROFILE_ROWS, NativeExecutionFocus},
    original::{MAX_CURRENT_REQUEST_WORK_PLAN_BYTES, NativeCurrentWorkRead},
    workers::MAX_WORKER_TASKS,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget,
    request_work::{MAX_CURRENT_REQUEST_WORK_SQL_BYTES, NativeRequestOrigin},
};

pub fn execution_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Boxed/MI: initial3 +request2 +tasks2 +layout1 +cache2 +profiles1 +finished runs1 +bindings1 +final3 =16 reader calls.
    // Azure: initial2 +the same selected10 +final1 =13. SET is separately reserved exactly once. If the finished runs take
    // too long, the driver asks for the state of its session, and then nothing asks for the bindings.
    caller.intersection(&CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: (MAX_EXECUTION_PROFILE_ROWS + 4 * MAX_WORKER_TASKS) as u32,
        max_pages: 1,
        page_bytes: 1024 * 1024,
        total_bytes: 4 * 1024 * 1024,
        max_sql_bytes: 4096,
        max_plan_bytes: MAX_CURRENT_REQUEST_WORK_PLAN_BYTES as u32,
        max_queries: 16,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
    })
}

#[async_trait::async_trait]
impl HeldRequest for NativeExecutionFocus {
    type Frame = ExecutionProfileRead;
    type Proof = ();
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        Ok((reader.read_current_execution_profile(self).await?, ()))
    }
}
/// A server of its own takes three to say which one it is, before and after. In between are the request, its texts twice, the
/// request again and the finished runs. If those take too long, the driver asks whether its session is still the same.
const MAX_READER_QUERIES: u32 = 12;
pub fn request_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: 1,
        page_rows: 1,
        max_sql_bytes: requested.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32),
        max_plan_bytes: requested.max_plan_bytes.min(MAX_CURRENT_REQUEST_WORK_PLAN_BYTES as u32),
        statement_timeout_ms: requested.statement_timeout_ms.min(1000),
        total_timeout_ms: requested.total_timeout_ms.min(5000),
        ..requested.clone()
    }
}

#[async_trait::async_trait]
impl HeldRequest for NativeRequestOrigin {
    type Frame = NativeCurrentWorkRead;
    type Proof = ();
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        Ok((reader.read_current_request_work(self.as_origin()).await?, ()))
    }
}
