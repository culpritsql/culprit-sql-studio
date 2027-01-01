//! Explicit scan composition over the native reader also used by the collector; results remain provisional until
//! final identity verification and confirmed shutdown. The default policy performs no native read.
use crate::activity::reads::{census_scope::CensusScope, held::ActivityReader};
use crate::request_work::memory::{NativeRequestMemory, choice::Choice};
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::{Coverage, Result, coverage::UnfitRows};
use culprit_protocol::CollectionBudget;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const MAX_ROWS: u32 = 200;
// Local owner3 +columns1 +grants1 +guarded SQL1 +local recheck3; Azure needs6. With more than MAX_ROWS requests, the list
// of them and the chosen ones are two more.
pub const MAX_QUERIES: u32 = 11;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(MAX_ROWS),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        page_bytes: requested.page_bytes.min(4 * 1024 * 1024),
        total_bytes: requested.total_bytes.min(64 * 1024 * 1024),
        max_sql_bytes: requested.max_sql_bytes.min(16 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(3_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    requested: bool,
) -> (Option<NativeRequestMemory>, Coverage) {
    if !requested {
        let mut coverage = Coverage::default();
        coverage.not_applicable(
            &sources::CURRENT_REQUEST_MEMORY,
            culprit_model::message!("provider.request_memory.not_requested"),
        );
        return (None, coverage);
    }
    match super::activity(sessions, bounded_budget(&CollectionBudget::default())) {
        Ok(mut reader) => collect_from(&mut reader).await,
        Err(error) => {
            let mut coverage = Coverage::default();
            coverage.source_failed(&sources::CURRENT_REQUEST_MEMORY, &error);
            (None, coverage)
        }
    }
}
async fn staged<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
) -> Result<(NativeRequestMemory, bool, Option<Choice>, Vec<UnfitRows>)> {
    let captured = reader.capture_memory(CensusScope::Database).await?;
    let context = reader.verify_memory_context(&captured.owner, &captured.scope).await?;
    let snapshot = NativeRequestMemory {
        context,
        source: sources::CURRENT_REQUEST_MEMORY.name.into(),
        observed_at: captured.context.at,
        observations: captured.observations,
    };
    if !snapshot.is_valid() {
        return Err(crate::row::invalid_data());
    }
    Ok((snapshot, captured.complete_scope, captured.choice, captured.unfit_rows))
}
pub async fn collect_from<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
) -> (Option<NativeRequestMemory>, Coverage) {
    let result = staged(reader).await;
    let result = culprit_protocol::confirm_shutdown(reader.close().await, result);
    let mut coverage = Coverage::default();
    match result {
        Ok((snapshot, complete_scope, choice, unfit_rows)) => {
            let read = snapshot.observations.len();
            coverage.completed(&sources::CURRENT_REQUEST_MEMORY, read);
            coverage.unfit_rows(&sources::CURRENT_REQUEST_MEMORY, &unfit_rows);
            if !complete_scope {
                coverage.partial(
                    &sources::CURRENT_REQUEST_MEMORY,
                    culprit_model::message!("provider.mssql.request_memory.partial"),
                );
            }
            if let Some(left_out) = choice.and_then(|choice| choice.words(read as u32)) {
                coverage.partial(&sources::CURRENT_REQUEST_MEMORY, left_out);
            }
            (Some(snapshot), coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::CURRENT_REQUEST_MEMORY, &error);
            (None, coverage)
        }
    }
}

#[cfg(test)]
mod tests;
