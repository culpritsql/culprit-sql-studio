use super::*;
use crate::{
    fixtures::{
        scripted::{Reader, member, metadata_with_visibility},
        writer_rows::{asked, orders},
    },
    subscription_writers::tests::session,
};
use culprit_model::SourceState;
use culprit_protocol::text_query::Row;

/// One connection from the first statement to the last.
struct Connection(Reader);

#[async_trait::async_trait]
impl QueryRead for Connection {
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.0.query(sql, limit).await
    }
    async fn query_array_rows(&mut self, sql: &str, asked: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.0.query_array_rows(sql, asked, limit).await
    }
}

const STARTED: &str = "2026-11-15T07:00:00Z";

fn server(version: u32, visible: bool) -> [Result<Vec<Row>>; 2] {
    [Ok(vec![metadata_with_visibility(version, "f", STARTED, visible)]), Ok(vec![member("127.0.0.1")])]
}

async fn ask(answers: Vec<Result<Vec<Row>>>) -> (Result<SubscriptionWritersRead>, Reader) {
    let context = {
        let mut reader = Reader { replies: server(180_000, true).into(), ..Default::default() };
        let before = metadata::activity(&mut reader, "127.0.0.1", 5432).await.unwrap();
        Context::observe(&mut reader, &before).await.unwrap().unwrap().read_context().unwrap()
    };
    let mut reader = Connection(Reader { replies: answers.into(), ..Default::default() });
    let execution = LocalResourceReadScope::from_context(&context).unwrap();
    let endpoint = ReadEndpoint {
        host: "127.0.0.1".into(),
        port: 5432,
        grammar: culprit_postgres_portable::PROFILE.grammar(),
        budget: LIMIT,
        approved: Ok(None),
    };
    let subscription = orders();
    let selection = SubscriptionSelection { execution: &execution, subscription: &subscription };
    let read = capture(&mut reader, selection, &endpoint).await;
    (read, reader.0)
}

#[tokio::test]
async fn one_statement_between_two_looks_at_the_server_names_the_session() {
    let rows = vec![asked(Some("orders")), session("77", "nightly-import", &["app.orders"], "1")];
    let answers = [server(180_000, true).to_vec(), vec![Ok(rows)], server(180_000, true).to_vec()].concat();
    let (read, reader) = ask(answers).await;
    let read = read.unwrap();
    assert_eq!((read.writers.sessions.len(), read.coverage.state), (1, SourceState::Collected));
    assert_eq!(reader.calls.iter().filter(|sql| **sql == query()).count(), 1);
    assert!(reader.calls.len() <= LIMIT.max_queries as usize && reader.replies.is_empty());
}

#[tokio::test]
async fn a_server_that_cannot_answer_is_not_asked_who_writes() {
    for (version, visible, expected) in [
        // This login would see only its own sessions, so "nobody" would be wrong.
        (180_000, false, ErrorCode::PermissionDenied),
        // It doesn't count what was in the way.
        (170_000, true, ErrorCode::Unsupported),
    ] {
        let (read, reader) = ask(server(version, visible).to_vec()).await;
        assert_eq!(read.err().unwrap().code, expected, "{version}");
        assert!(!reader.calls.contains(&query()), "{version}");
    }
}

#[tokio::test]
async fn a_server_that_started_again_meanwhile_does_not_answer_for_the_incident() {
    let later =
        [Ok(vec![metadata_with_visibility(180_000, "f", "2026-11-15T09:59:59Z", true)]), Ok(vec![member("127.0.0.1")])];
    let answers = [server(180_000, true).to_vec(), vec![Ok(vec![asked(Some("orders"))])], later.to_vec()].concat();
    assert_eq!(ask(answers).await.0.err().unwrap().code, CollectionStop::SourceChanged.error().code);
}
