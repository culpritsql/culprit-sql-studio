use super::*;
use crate::{
    node_work::tests::{answered_by_session, killed, slow_storage},
    reads::fixture::{NODE, OTHER_NODE, Reader, probe, row},
};
use culprit_model::error::{DatabaseCode, DatabaseFailure};
use culprit_protocol::text_query::Row;

/// Thirty seconds of the last minute. The clock of the fixture says 06:00.
fn about(node: &str, request: NodeWorkRequest) -> NodeWorkRequest {
    NodeWorkRequest {
        node: node.into(),
        from: "2020-01-01T05:59:10Z".into(),
        until: "2020-01-01T05:59:40Z".into(),
        ..request
    }
}

fn server(changes: &[(&str, Option<&str>)]) -> Vec<Result<Vec<Row>>> {
    let known = [("ash_request_ids", Some("t")), ("ash_sessions", Some("t"))];
    vec![
        Ok(vec![probe(&[&known, changes].concat())]),
        Ok(vec![row(&[("node", Some(NODE))])]),
        Ok(vec![row(&[("backend", Some("777"))])]),
    ]
}

fn import() -> Result<Vec<Row>> {
    Ok(vec![answered_by_session("2020-01-01T05:30:00.000000Z", "nightly-import", "7", "90", "100", false)])
}

fn late() -> Result<Vec<Row>> {
    Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("57014")))
}

async fn asked(request: &NodeWorkRequest, answers: Vec<Result<Vec<Row>>>) -> (Result<NodeWorkRead>, Vec<String>) {
    let replies: Vec<_> = server(&[]).into_iter().chain(answers).chain(server(&[])).collect();
    let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    let endpoint = Endpoint { host: "h", port: 5433, grammar };
    let read = capture(&mut reader, &endpoint, request, Approval::default()).await;
    assert!(reader.replies.is_empty() || read.is_err(), "it asked less than it should");
    (read, reader.calls)
}

fn names(read: &Result<NodeWorkRead>) -> Vec<&str> {
    let workers = &read.as_ref().unwrap().work.workers;
    workers.iter().filter_map(|worker| worker.client.application.as_deref()).collect()
}

#[tokio::test]
async fn the_node_answers_from_its_own_samples_and_asks_no_other() {
    for request in [slow_storage(NODE), killed(None)] {
        let (read, sent) = asked(&about(NODE, request), vec![import()]).await;
        assert_eq!(names(&read), ["nightly-import"]);
        let read = read.unwrap();
        assert!(read.work.matches_read(&read.context) && read.coverage.is_valid());
        assert_eq!(sent.len(), 7, "{sent:?}");
        assert!(sent[3].contains("yb_active_session_history(") && !sent[3].contains("gv$"), "{sent:?}");
        assert!(!sent.iter().any(|sql| sql.contains("set_config")), "nobody allows it to ask the others: {sent:?}");
    }
    let elsewhere = asked(&about(OTHER_NODE, slow_storage(NODE)), vec![]).await.0.err().unwrap();
    assert_eq!(elsewhere.code, CollectionStop::SourceChanged.error().code, "nobody else has these samples");
    let late = asked(&about(NODE, slow_storage(NODE)), vec![late()]).await.0.err().unwrap();
    assert_eq!(late.code, ErrorCode::Timeout);
}

#[tokio::test]
async fn a_login_that_sees_only_itself_is_told_which_right_it_needs() {
    for (change, code) in
        [(("all_stats", Some("f")), ErrorCode::PermissionDenied), (("ash_sessions", Some("f")), ErrorCode::Unsupported)]
    {
        let mut reader = Reader { replies: server(&[change]).into(), ..Reader::default() };
        let endpoint = Endpoint { host: "h", port: 5433, grammar: culprit_yugabyte_portable::PROFILE.grammar() };
        let request = about(NODE, slow_storage(NODE));
        let refused = capture(&mut reader, &endpoint, &request, Approval::default()).await.err().unwrap();
        assert_eq!((refused.code, reader.calls.len()), (code, 3), "nobody lists an empty answer");
        assert_eq!(refused.message.contains("pg_read_all_stats"), code == ErrorCode::PermissionDenied);
    }
}
