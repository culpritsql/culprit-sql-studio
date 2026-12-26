use super::*;
use culprit_model::{DatabaseIdentity, error::StoppedRead};
use culprit_protocol::{
    CollectionTarget, SourcePartition,
    text_query::{ArrayParameter, MeteredQuery, QueryRead, Row},
};

/// A session after its last question.
struct After(Option<u64>);

#[async_trait::async_trait]
impl QueryRead for After {
    fn connection_generation(&self) -> Option<u64> {
        self.0
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        panic!("the check at the end reads nothing: {sql}")
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, _: usize) -> Result<Vec<Row>> {
        panic!("the check at the end reads nothing: {sql}")
    }
}

impl MeteredQuery for After {
    fn queries(&self) -> u32 {
        7
    }
}

impl TimedQuery for After {
    fn shorten_statements(&mut self, _: std::time::Duration) {
        panic!("the check at the end reads nothing")
    }
}

#[async_trait::async_trait]
impl NativeRead for After {
    fn metrics(&self) -> Option<ClientReadMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

#[tokio::test]
async fn a_poll_stays_verified_if_its_last_question_cost_the_connection_and_only_then() {
    let database = DatabaseIdentity::server(culprit_postgres_portable::ID, "shop", "fixture.invalid", 5432, None);
    let context = NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::Target,
        database_writable: Some(true),
        observed_from: "2026-01-17T10:00:00Z".into(),
        observed_until: "2026-01-17T10:00:01Z".into(),
    };
    for (now, ended, verified) in
        [(Some(1), false, true), (Some(2), false, false), (None, false, false), (None, true, true)]
    {
        let mut reader = ActivityReader::fixture(After(now), CollectionBudget::default());
        assert!(!reader.verify().await.unwrap(), "nothing was read yet");
        reader.observed = Some(Observed { context: context.clone(), generation: Some(1), ended });
        assert_eq!(reader.verify().await.unwrap(), verified, "connection {now:?}, ended by the last question: {ended}");
    }
}
