//! Provider host adapter for admitted routes, bounded reads, and planner execution over the wire transport.
//! Native policy and plan interpretation are supplied by the session owner.

pub mod catalog;
pub mod connect;
pub mod executor;
pub mod generic;
mod lost_read;
mod observation;
pub mod policy;
pub mod read;
pub mod results;
pub mod rows;
pub mod safety;
#[cfg(any(test, feature = "native-test-support"))]
pub mod scripted_rows;
pub mod trust;

pub use connect::{COLLECTOR, Connector, EXECUTION, INTERACTIVE, SessionLimits, map_error, sql_state};
use culprit_pgwire::{ObservedSession, rows::Row};
pub use executor::SqlExecutor;
pub use observation::observe;
pub use policy::{GenericPlan, LostReadPolicy, PlanPolicy, PreparedPlan, WirePolicy};
pub use read::{
    ApplicationReadScope, ArrayParameter, BorrowedQuery, NativeRead, NativeReadFailure, NativeResult, QueryRead,
    ReadSession, query as read_query, query_bounded as read_query_bounded, query_one as read_query_one,
};
pub use rows::{query, query_bounded, query_one};

pub use culprit_protocol::text_query::NoticeRead;

/// Interactive projection over the same bounded SQL interface. It makes no owned-shutdown claim.
pub struct BorrowedRead<'a>(pub &'a ObservedSession);
impl<'a> BorrowedRead<'a> {
    pub fn new(session: &'a ObservedSession) -> Self {
        Self(session)
    }
}

#[async_trait::async_trait]
impl QueryRead for BorrowedRead<'_> {
    async fn query(&mut self, sql: &str, limit: usize) -> culprit_model::Result<Vec<Row>> {
        rows::checked_query(self.0.client(), sql, limit).await
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: ArrayParameter,
        limit: usize,
    ) -> culprit_model::Result<Vec<Row>> {
        let rows =
            self.0.client().query_array(sql, read::array_value(&values)).await.map_err(connect::map_read_error)?;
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

#[cfg(test)]
mod fixture {
    pub use culprit_postgres_portable::ID as POSTGRES;
    pub use culprit_yugabyte_portable::ID as YUGABYTE;

    pub fn roster() -> culprit_model::Roster {
        culprit_model::Roster::new(
            [&culprit_postgres_portable::PROFILE, &culprit_yugabyte_portable::PROFILE],
            &[&POSTGRES, &YUGABYTE],
        )
        .expect("two distinct wire profiles")
    }
}
