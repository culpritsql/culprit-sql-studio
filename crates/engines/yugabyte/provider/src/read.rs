//! App projections use the same owned PostgreSQL-wire reader as background observations.
pub(crate) use culprit_pgwire::rows::Row;
use culprit_pgwire_host::{ApplicationReadScope, Connector, INTERACTIVE};
pub(crate) use culprit_pgwire_host::{
    NoticeRead, QueryRead, ReadSession, read_query as query, read_query_bounded as query_bounded,
    read_query_one as query_one,
};
use std::time::Duration;

pub(crate) fn application(connector: Connector, window: Duration) -> ReadSession {
    ReadSession::new(connector, culprit_read::application_budget(window))
}

pub(crate) fn interactive_observe(connector: Connector, timeout: Duration) -> ReadSession {
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + timeout);
    ReadSession::application(connector, INTERACTIVE, scope)
}

/// Bounds a single borrowed sub-read inside an already-owned [`ReadSession`] whose caller still settles `.finish()`.
#[cfg(feature = "native-test-support")]
pub async fn substep_deadline<T>(
    budget: Duration,
    work: impl std::future::Future<Output = culprit_model::Result<T>>,
) -> culprit_model::Result<T> {
    tokio::time::timeout(budget, work).await.unwrap_or_else(|_| Err(culprit_model::limits::timeout_error()))
}
