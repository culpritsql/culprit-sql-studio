//! App projections use the same owned PostgreSQL-wire reader as background observations.
use culprit_pgwire::{ApplicationReadScope, Connector, INTERACTIVE};
pub(crate) use culprit_pgwire::{
    NoticeRead, QueryRead, ReadSession, Row, read_query as query, read_query_bounded as query_bounded,
    read_query_one as query_one,
};
use std::time::Duration;

pub(crate) fn application(connector: Connector, window: Duration) -> ReadSession {
    ReadSession::for_engine(connector, culprit_read::application_budget(window), culprit_core::engine_ids::YUGABYTE)
}

pub(crate) fn interactive_observe(connector: Connector, timeout: Duration) -> ReadSession {
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + timeout);
    ReadSession::application_for_engine(connector, INTERACTIVE, scope, culprit_core::engine_ids::YUGABYTE)
}

/// Bounds a single borrowed sub-read inside an already-owned [`ReadSession`] whose caller still settles `.finish()`.
pub(crate) async fn substep_deadline<T>(
    budget: Duration,
    work: impl std::future::Future<Output = culprit_core::Result<T>>,
) -> culprit_core::Result<T> {
    tokio::time::timeout(budget, work).await.unwrap_or_else(|_| Err(culprit_core::limits::timeout_error()))
}
