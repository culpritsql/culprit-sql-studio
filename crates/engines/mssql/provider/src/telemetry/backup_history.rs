//! Select the native backup-history capture and bind its bounded frame to the installed host.
use crate::{
    SourceReadMetrics,
    backup_history::capture::BackupHistoryReader,
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_core::{
    read_adapter::{BoundFrozenReader, FrozenSource},
    telemetry::*,
};
use culprit_model::Result;
use culprit_mssql_knowledge::backup_history::BackupHistoryFrame;
use std::sync::Arc;
// Boxed/MI: first observed-platform1 +shared authority3, metadata before/after/final3,
// admission1 +history1 +final shared authority3. Azure uses its existing logical/physical owner instead.
const MAX_READER_QUERIES: u32 = 12;
const MAX_QUERIES: u32 = MAX_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const MAX_PAGE_BYTES: u32 = 256 * 1024;
const MAX_FRAME_BYTES: u32 = 512 * 1024;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_MSSQL_BACKUP_HISTORY_ROWS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_FRAME_BYTES),
        max_pages: requested.max_pages.min(MAX_MSSQL_BACKUP_HISTORY_ROWS),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

type BackupHistorySource = FrozenSource<BoundFrozenReader<BackupHistoryFrame, SourceReadMetrics>>;

pub(super) fn open(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<BackupHistorySource> {
    with_io(ReadSession::collection(pool, bounded_budget(&request.budget))?, request, host, port)
}

fn with_io<R: NativeRead + 'static>(
    io: R,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<BackupHistorySource> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::BackupHistory)) {
        return Err(invalid_data());
    }
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    request.budget.validate()?;
    let reader = BackupHistoryReader::new(io, host, port, request.budget.max_snapshot_rows);
    let bound = BoundFrozenReader::new(
        Box::new(reader),
        |frame, _request| culprit_core::facts::mssql::bind_backup_history(frame),
        |work| ReadWorkMetrics::from_mssql_session(work.client, work.session),
    );
    FrozenSource::new(bound, &request)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_tests;
