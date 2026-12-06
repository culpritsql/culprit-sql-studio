//! A running statement on another backend: pg_stat_activity for state, waits and elapsed time, the pg_stat_progress_*
//! views for the commands that report progress, and the statement's estimated plan (EXPLAIN, never ANALYZE).

#[cfg(test)]
use culprit_core::facts::postgres::project_postgres_progress as project;
use culprit_model::{Error, Result, session_number, t};
use culprit_postgres_knowledge::request_work::acquisition::ProgressRead;
#[cfg(test)]
use culprit_postgres_knowledge::request_work::progress::{copy_text, no_operator_progress, phase_fraction};

use crate::connect::Connector;
use crate::read::NativeRead;
use crate::{native, read::ReadSession};
#[cfg(test)]
use culprit_core::telemetry::*;
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
};
mod analyze;
mod cluster;
mod copy;
pub(crate) mod frozen;
mod index;
pub(crate) use index::read_wait;
mod maintenance;
mod reader;
#[cfg(test)]
use culprit_core::read_adapter::{
    BoundPostgresProgress as CapturedProgress, PostgresProgressRead as Acquired, bind_postgres_progress,
};
#[cfg(test)]
async fn capture<R: crate::read::QueryRead>(
    io: &mut R,
    endpoint: (&str, u16),
    pid: u32,
    original: Option<&ActivityRequestFocus>,
    budget: &CollectionBudget,
    mode: reader::Mode,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Acquired> {
    if original.is_some_and(|focus| {
        !focus.is_valid() || matches!(mode, reader::Mode::CurrentWork) && !focus.is_current_request_work_focus()
    }) {
        return Err(native::invalid());
    }
    let read =
        reader::capture(io, endpoint, pid, original.map(ActivityRequestFocus::request_origin), budget, mode, grammar)
            .await?;
    bind_postgres_progress(read, original)
}

mod selected;
mod source;
mod vacuum;
#[cfg(test)]
pub(crate) use source::fixture_source;
pub(crate) use source::{profile_source, source};
#[cfg(test)]
mod non_index_tests;
#[cfg(test)]
mod retained_tests;
#[cfg(test)]
pub(crate) mod test_support;

// One owned setup, two database/member bounds, two actor points and at most four selected progress views.
const MAX_PROGRESS_QUERIES: u32 = 11;
const MAX_LIVE_PROGRESS_QUERIES: u32 = MAX_PROGRESS_QUERIES + 1;
// One setup, two native metadata/member bounds, two actor points and one selected COPY read.
const MAX_CURRENT_WORK_QUERIES: u32 = 8;
const MAX_PROGRESS_ROWS: u32 = 1;
const PROGRESS_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const PROGRESS_TOTAL_TIMEOUT_MS: u32 = 5_000;

/// State, waits, elapsed time and command progress. The caller adds the estimated plan when asked for it.
pub(crate) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_PROGRESS_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_PROGRESS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_PROGRESS_ROWS);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(PROGRESS_STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(PROGRESS_TOTAL_TIMEOUT_MS);
    budget
}

pub(crate) fn current_work_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_queries = budget.max_queries.min(MAX_CURRENT_WORK_QUERIES);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32);
    budget
}

#[cfg(test)]
pub(crate) async fn capture_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    session: &str,
    original: Option<&ActivityRequestFocus>,
    budget: &CollectionBudget,
) -> Result<MaintenanceProgressSnapshot> {
    let pid = pid(session)?;
    match capture(reader, (host, port), pid, original, budget, reader::Mode::Retained, crate::fixture_owner().grammar())
        .await?
        .progress
    {
        CapturedProgress::Maintenance(snapshot) => Ok(snapshot),
        CapturedProgress::CurrentWork(_) => Err(native::invalid()),
    }
}

pub(crate) async fn query_progress(connector: &Connector, session: &str) -> Result<ProgressRead> {
    let pid = pid(session)?;
    let mut budget = bounded_budget(&CollectionBudget::default());
    budget.max_queries = MAX_LIVE_PROGRESS_QUERIES;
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

fn pid(session: &str) -> Result<u32> {
    u32::try_from(session_number(session)?)
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
        .ok_or_else(|| Error::invalid(t!("provider.postgres.error.not_a_pid", session = session)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::ConnectionSpec;
    use culprit_core::engine_ids;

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
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            crate::wire::connector(
                &ConnectionSpec { engine: Some(engine_ids::POSTGRES), host: "localhost".into(), ..Default::default() },
                owner,
            )
        }
        .unwrap();
        let error = query_progress(&connector, "99999999999").await.err().unwrap();
        assert_eq!(error.message, "'99999999999' is not a pid");
    }
}
