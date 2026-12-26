//! A statement that does nearly all the work of a minute. Only the counters of the server remember it.
use super::{actor::Actor, case, connection_spec, owner, session, specification};
use crate::rows::quote_ident;
use culprit_protocol::CollectionBudget;
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

const CASE_TIMEOUT: Duration = Duration::from_secs(240);
const RUNS: u32 = 3;

pub struct CountedWorkFixture {
    pub cancellation: CancellationToken,
    schema: String,
    works: Actor,
}

impl CountedWorkFixture {
    pub async fn run(body: for<'a> fn(&'a mut Self) -> LocalBoxFuture<'a, ()>) {
        let mut fixture = Box::new(Box::pin(Self::open()).await);
        let cancellation = fixture.cancellation.clone();
        let body = AssertUnwindSafe(Box::pin(body(&mut fixture))).catch_unwind();
        let completed = case::finish(CASE_TIMEOUT, &cancellation, body).await;
        // The end of a case cancels what is new. The cleanup is of the case itself.
        let settled = !cancellation.is_cancelled() && Box::pin(fixture.cleanup()).await;
        if let Err(panic) = completed.value {
            std::panic::resume_unwind(panic);
        }
        assert!(!completed.deadline_reached, "the case took too long; cleaned up: {settled}");
        assert!(settled, "the session has to end before its table goes");
    }

    async fn open() -> Self {
        let cancellation = CancellationToken::new();
        let everybody = connection_spec();
        specification(everybody.database.as_ref().unwrap(), CollectionBudget::default()).await;
        let mut works = session(&everybody, "fixture-report", &cancellation).await;
        let schema = format!("culprit_work_{}", owner());
        let quoted = quote_ident(&schema);
        let create = format!(
            "CREATE SCHEMA {quoted};CREATE TABLE {quoted}.folders AS SELECT id,id/9 AS parent FROM pg_catalog.generate_series(1,5000) id"
        );
        works.execute(&create).await.unwrap();
        Self { cancellation, schema, works }
    }

    /// The tables have no index, so each run compares every folder with every other one.
    fn statement(&self) -> String {
        let folders = format!("{}.folders", quote_ident(&self.schema));
        format!("SELECT count(*) FROM {folders} one JOIN {folders} other ON other.parent>one.id+17")
    }

    pub async fn work(&mut self) {
        let sql = self.statement();
        for _ in 0..RUNS {
            self.works.start_workload(sql.clone()).unwrap();
            self.works.settle_for(Duration::from_secs(60)).await.unwrap();
        }
    }

    /// The server's own number of the statement.
    pub async fn statement_id(&mut self) -> String {
        const ID: &str = "SELECT queryid::text FROM pg_stat_statements WHERE query LIKE '%'||$1||'%folders one JOIN%'";
        let schema = self.schema.clone();
        self.works.one(ID, &[&schema]).await.unwrap().get(0)
    }

    async fn cleanup(&mut self) -> bool {
        let dropped = self.works.execute(&format!("DROP SCHEMA {} CASCADE", quote_ident(&self.schema))).await.is_ok();
        dropped & Box::pin(self.works.retire()).await
    }
}
