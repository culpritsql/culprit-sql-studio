//! A running statement on another backend: pg_stat_activity for state, waits and elapsed time, the pg_stat_progress_*
//! views for the commands that report progress, and the statement's estimated plan (EXPLAIN, never ANALYZE).

use culprit_model::{Error, Result, session_number, t};
use culprit_postgres_knowledge::request_work::acquisition::ProgressRead;
#[cfg(test)]
use culprit_postgres_knowledge::request_work::progress::{copy_text, no_operator_progress};

use crate::connect::Connector;
use crate::read::{NativeRead, ReadSession};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
};
pub(crate) mod analyze;
pub(crate) mod cluster;
pub(crate) mod copy;
pub(crate) mod frozen;
pub(crate) mod index;
pub(crate) use index::read_wait;
pub(crate) mod maintenance;
pub(crate) mod reader;
mod selected;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vacuum;

// One owned setup, two database/member bounds, two actor points and at most four selected progress views.
const MAX_PROGRESS_QUERIES: u32 = 11;
const MAX_LIVE_PROGRESS_QUERIES: u32 = MAX_PROGRESS_QUERIES + 1;
// One setup, two native metadata/member bounds, two actor points and one selected COPY read.
const MAX_CURRENT_WORK_QUERIES: u32 = 8;
const MAX_PROGRESS_ROWS: u32 = 1;
const PROGRESS_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const PROGRESS_TOTAL_TIMEOUT_MS: u32 = 5_000;

/// State, waits, elapsed time and command progress. The caller adds the estimated plan when asked for it.
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_PROGRESS_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_PROGRESS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_PROGRESS_ROWS);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(PROGRESS_STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(PROGRESS_TOTAL_TIMEOUT_MS);
    budget
}

pub fn current_work_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_queries = budget.max_queries.min(MAX_CURRENT_WORK_QUERIES);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32);
    budget
}

pub fn live_progress_budget() -> CollectionBudget {
    let mut budget = bounded_budget(&CollectionBudget::default());
    budget.max_queries = MAX_LIVE_PROGRESS_QUERIES;
    budget
}

pub(crate) async fn query_progress(connector: &Connector, session: &str) -> Result<ProgressRead> {
    let pid = pid(session)?;
    let budget = live_progress_budget();
    let mut io = ReadSession::new(connector.clone(), budget.clone());
    let captured = reader::capture(
        &mut io,
        (&connector.host, connector.port),
        pid,
        None,
        &budget,
        reader::Mode::Live,
        connector.owner().grammar(),
    )
    .await;
    if io.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    captured
}

pub(crate) fn pid(session: &str) -> Result<u32> {
    u32::try_from(session_number(session)?)
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
        .ok_or_else(|| Error::invalid(t!("provider.postgres.error.not_a_pid", session = session)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_postgres_knowledge::request_work::{PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress};
    use culprit_protocol::connection::ConnectionSpec;

    // What a running statement's progress says, word for word.
    #[test]
    fn progress_in_english() {
        let copy = PostgresCopyProgress {
            database_oid: "1".into(),
            relation_oid: "0".into(),
            command: PostgresCopyCommand::From,
            io_type: PostgresCopyIo::File,
            bytes_processed: None,
            bytes_total: Some("0".into()),
            tuples_processed: Some("1200".into()),
            tuples_excluded: None,
            tuples_skipped: None,
        };
        assert_eq!(copy_text(&copy), "COPY FROM FILE · 1200 rows so far");
        assert_eq!(
            no_operator_progress(),
            "PostgreSQL doesn't report how far a running query has got, operator by operator. Culprit shows the plan \
             PostgreSQL estimated for it and how long it has been running. CREATE INDEX, VACUUM, ANALYZE, CLUSTER and \
             COPY report their own progress."
        );
    }

    // A session that can't be a backend's pid is refused before anything connects.
    #[tokio::test]
    async fn a_session_that_is_no_pid_in_english() {
        let roster = crate::native_roster();
        let connector = {
            let owner = roster.require(&culprit_postgres_portable::ID).unwrap();
            crate::wire::connector(
                &ConnectionSpec {
                    engine: Some(culprit_postgres_portable::ID),
                    host: "localhost".into(),
                    ..Default::default()
                },
                owner,
            )
        }
        .unwrap();
        let error = query_progress(&connector, "99999999999").await.err().unwrap();
        assert_eq!(error.message, "'99999999999' is not a pid");
    }
}
