//! Shared PostgreSQL wire transport, planner trust, and bounded SQL execution for PostgreSQL-wire providers.
//! Contains zero PostgreSQL heap collectors, probes, or YugabyteDB DocDB/QPM policies.

pub mod activity;
pub mod catalog;
pub mod connect;
pub mod executor;
pub mod generic;
pub mod helpers;
pub mod read;
pub mod results;
pub mod rows;
pub mod settings;
pub mod trust;

pub use connect::{
    COLLECTOR, Connector, EXECUTION, INTERACTIVE, ObservedSession, SessionLimits, SettledClient, map_error, sql_state,
};
pub use executor::SqlExecutor;
pub use read::{
    ApplicationReadScope, NativeRead, NativeReadFailure, NativeResult, QueryRead, ReadSession, query as read_query,
    query_bounded as read_query_bounded, query_one as read_query_one,
};
pub use rows::{LIST_SEPARATOR, Row, TAG, iso, query, query_bounded, query_one, quote_ident, tagged};
pub use trust::{elevated as elevated_login, elevated_read, not_its_own as foreign_statement};

/// Distributed native observations must carry warning counts alongside bounded wire reads.
#[async_trait::async_trait]
pub trait NoticeRead: QueryRead {
    fn notices(&self) -> u64;
}

/// Interactive projection over the same bounded SQL interface. It makes no owned-shutdown claim.
pub struct BorrowedRead<'a>(pub &'a ObservedSession);
impl<'a> BorrowedRead<'a> {
    pub fn new(session: &'a ObservedSession) -> Self {
        Self(session)
    }
}

#[async_trait::async_trait]
impl QueryRead for BorrowedRead<'_> {
    async fn query(&mut self, sql: &str, limit: usize) -> culprit_core::Result<Vec<Row>> {
        rows::checked_query(&self.0.client, sql, limit).await
    }
}

impl NoticeRead for BorrowedRead<'_> {
    fn notices(&self) -> u64 {
        self.0.notices()
    }
}

impl NoticeRead for ReadSession {
    fn notices(&self) -> u64 {
        ReadSession::notices(self)
    }
}
