//! Shared PostgreSQL wire transport, planner trust, and bounded SQL execution for PostgreSQL-wire providers.
//! Native policy and plan interpretation are supplied by the session owner.

pub mod activity;
pub mod catalog;
pub mod connect;
pub mod executor;
pub mod generic;
pub mod helpers;
pub mod policy;
pub mod read;
pub mod results;
pub mod rows;
pub mod settings;
pub mod statements;
pub mod trust;
#[cfg(any(test, feature = "native-test-support"))]
pub mod wire_fixture;

pub use connect::{
    COLLECTOR, Connector, EXECUTION, INTERACTIVE, ObservedSession, SessionLimits, SettledClient, WireClient, map_error,
    sql_state,
};
pub use executor::SqlExecutor;
pub use policy::{GenericPlan, PlanPolicy, WirePolicy};
pub use read::{
    ApplicationReadScope, ArrayParameter, NativeRead, NativeReadFailure, NativeResult, QueryRead, ReadSession,
    query as read_query, query_bounded as read_query_bounded, query_one as read_query_one,
};
pub use rows::{LIST_SEPARATOR, Row, TAG, iso, query, query_bounded, query_one, tagged};
pub use trust::{elevated as elevated_login, elevated_read};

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
        rows::checked_query_decorated(&self.0.client, &self.0.policy.sql(sql), limit).await
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: ArrayParameter,
        limit: usize,
    ) -> culprit_core::Result<Vec<Row>> {
        let sql = self.0.policy.sql(sql);
        let rows = self.0.client.query_raw(sql.as_str(), [values.value()]).await.map_err(connect::map_error)?;
        read::response::text_projection(rows, limit).await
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
