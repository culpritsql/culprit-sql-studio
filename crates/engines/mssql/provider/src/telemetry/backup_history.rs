//! Open the bounded SQL Server backup-history reader. The Workspace registration binds its frozen frame.
use crate::{SourceReadMetrics, backup_history::capture::BackupHistoryReader, conn::Pool, read::ReadSession};
use culprit_model::Result;
use culprit_mssql_knowledge::backup_history::{BackupHistoryFrame, MAX_ROWS};
use culprit_protocol::CollectionBudget;
use std::sync::Arc;
// Boxed/MI: first observed-platform1 +shared authority3, metadata before/after/final3,
// admission1 +history1 +final shared authority3. Azure uses its existing logical/physical owner instead.
const MAX_READER_QUERIES: u32 = 12;
const MAX_QUERIES: u32 = MAX_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const MAX_PAGE_BYTES: u32 = 256 * 1024;
const MAX_FRAME_BYTES: u32 = 512 * 1024;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_FRAME_BYTES),
        max_pages: requested.max_pages.min(MAX_ROWS),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub type BackupHistoryCapture =
    Box<dyn culprit_read::NativeFrozenCapture<Frame = BackupHistoryFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<BackupHistoryCapture> {
    let budget = bounded_budget(budget);
    budget.validate()?;
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(Box::new(BackupHistoryReader::new(io, host, port, budget.max_snapshot_rows)))
}

#[cfg(test)]
use culprit_core::telemetry::*;
#[cfg(test)]
type BackupHistorySource = culprit_core::read_adapter::FrozenSource<
    culprit_core::read_adapter::BoundFrozenReader<BackupHistoryFrame, SourceReadMetrics>,
>;
#[cfg(test)]
fn with_io<R: crate::read::NativeRead + 'static>(
    io: R,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<BackupHistorySource> {
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let native = Box::new(BackupHistoryReader::new(io, host, port, request.budget.max_snapshot_rows));
    culprit_core::facts::mssql::bind_backup_history_capture(native, &request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })
}

#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod tests;
