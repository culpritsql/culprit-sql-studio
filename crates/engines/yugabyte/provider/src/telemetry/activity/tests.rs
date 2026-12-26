use super::*;
use culprit_protocol::text_query::{ArrayParameter, MeteredQuery, QueryRead, Row};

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
        9
    }
}

impl TimedQuery for After {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}

impl NoticeRead for After {
    fn notices(&self) -> u64 {
        0
    }
}

#[async_trait::async_trait]
impl NativeRead for After {
    fn metrics(&self) -> Option<ClientReadMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

#[tokio::test]
async fn a_poll_stays_verified_if_its_last_question_cost_the_connection_and_only_then() {
    for (now, ended, verified) in
        [(Some(1), false, true), (Some(2), false, false), (None, false, false), (None, true, true)]
    {
        let mut reader = ActivityReader {
            io: After(now),
            host: "fixture.invalid".into(),
            port: 5433,
            budget: CollectionBudget::default(),
            last: LastBlockers::default(),
            seen: None,
            observed: None,
        };
        assert!(!reader.verify().await.unwrap(), "nothing was read yet");
        reader.observed = Some(Observed { generation: Some(1), ended });
        assert_eq!(reader.verify().await.unwrap(), verified, "connection {now:?}, ended by the last question: {ended}");
    }
}
