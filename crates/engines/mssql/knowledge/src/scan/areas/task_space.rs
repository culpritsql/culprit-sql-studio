//! The explicit scan and collector reuse one native task reader. No default scan or Live poll adds this SQL.
use crate::activity::reads::held::ActivityReader;
use crate::request_work::task_space::NativeTaskSpaceSnapshot;
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::Coverage;
use culprit_protocol::CollectionBudget;

// A populated read uses one task inventory and three guarded participant/detail reads. Source authority
// is observed at acquisition start/end and once more for collector completion, on the same held reader.
const TASK_AND_REQUEST_QUERIES: u32 = 4;
const AZURE_AUTHORITY_QUERIES: u32 = 1;
const BOXED_AUTHORITY_QUERIES: u32 = 3; // Existing platform, instance/process and database authority reads.
const SOURCE_AUTHORITY_POINTS: u32 = 3;
pub const AZURE_QUERIES: u32 = 1 + SOURCE_AUTHORITY_POINTS * AZURE_AUTHORITY_QUERIES + TASK_AND_REQUEST_QUERIES;
pub const BOXED_QUERIES: u32 = SOURCE_AUTHORITY_POINTS * BOXED_AUTHORITY_QUERIES + TASK_AND_REQUEST_QUERIES;
/// A cut list asks once more, for the tasks that hold much.
pub const QUERIES_FOR_A_CUT_LIST: u32 = 1;
// Discovery starts before the native profile is known; retain the larger supported envelope.
pub const MAX_QUERIES: u32 =
    QUERIES_FOR_A_CUT_LIST + if BOXED_QUERIES > AZURE_QUERIES { BOXED_QUERIES } else { AZURE_QUERIES };

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested
            .max_snapshot_rows
            .min(crate::activity::reads::held::tempdb::MAX_NATIVE_ROWS as u32),
        page_rows: requested.page_rows.min(crate::activity::reads::held::tempdb::MAX_NATIVE_ROWS as u32),
        max_sql_bytes: requested.max_sql_bytes.min(16 * 1024),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    requested: bool,
) -> (Option<NativeTaskSpaceSnapshot>, Coverage) {
    if !requested {
        let mut coverage = Coverage::default();
        coverage.not_applicable(&sources::TASK_SPACE, culprit_model::message!("provider.task_space.not_requested"));
        return (None, coverage);
    }
    match super::activity(sessions, bounded_budget(&CollectionBudget::default())) {
        Ok(mut reader) => collect_from(&mut reader).await,
        Err(error) => {
            let mut coverage = Coverage::default();
            coverage.source_failed(&sources::TASK_SPACE, &error);
            (None, coverage)
        }
    }
}

pub async fn collect_from<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
) -> (Option<NativeTaskSpaceSnapshot>, Coverage) {
    let result = reader.capture_task_space().await;
    let result = culprit_protocol::confirm_shutdown(reader.close().await, result);
    let mut coverage = Coverage::default();
    match result {
        Ok(captured) => {
            coverage.completed(&sources::TASK_SPACE, captured.snapshot.observations.len());
            coverage.unread_counts(&sources::TASK_SPACE, &captured.unread_counts);
            coverage.unfit_rows(&sources::TASK_SPACE, &captured.unfit_rows);
            if captured.limited {
                coverage.partial(&sources::TASK_SPACE, culprit_model::message!("provider.mssql.task_space.limited"));
            }
            if captured.partly_visible {
                coverage
                    .partial(&sources::TASK_SPACE, culprit_model::message!("provider.mssql.task_space.partly_visible"));
            }
            if !captured.context_complete {
                coverage.partial(
                    &sources::TASK_SPACE,
                    culprit_model::message!("provider.mssql.task_space.context_partial"),
                );
            }
            (Some(captured.snapshot), coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::TASK_SPACE, &error);
            (None, coverage)
        }
    }
}

#[cfg(test)]
mod tests;
