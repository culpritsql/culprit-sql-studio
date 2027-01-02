use super::*;
use crate::{
    node_work::tests::{answered_by_session, killed, slow_storage},
    probe::show_all_nodes_sql,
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
    let known = [("ash_request_ids", "t"), ("ash_sessions", "t"), ("node", NODE), ("backend", "777")];
    let known = known.map(|(name, value)| (name, Some(value)));
    let answer = probe(&[&known, changes].concat());
    vec![Ok(vec![answer.clone()]), Ok(vec![answer])]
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
    let named = reader.values.iter().filter_map(|values| match values {
        ArrayParameter::Text(values) => values.get(4).cloned(),
        _ => None,
    });
    let named: Vec<_> = named.collect();
    assert!(named.len() < 2, "one statement names the sessions: {named:?}");
    (read, reader.calls.into_iter().chain(named).collect())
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
        assert_eq!(sent.len(), 5, "{sent:?}");
        assert!(sent[2].contains("yb_active_session_history(") && !sent[2].contains("gv$"), "{sent:?}");
        assert!(!sent.iter().any(|sql| sql.contains("set_config")), "nobody allows it to ask the others: {sent:?}");
    }
    let elsewhere = asked(&about(OTHER_NODE, killed(None)), vec![]).await.0.err().unwrap();
    assert_eq!(elsewhere.code, CollectionStop::SourceChanged.error().code, "nobody else knows what it killed");
    let late = asked(&about(NODE, slow_storage(NODE)), vec![late()]).await.0.err().unwrap();
    assert_eq!(late.code, ErrorCode::Timeout);
}

fn may(has_view: &str, is_on: &str, may_set: &str) -> Result<Vec<Row>> {
    Ok(vec![row(&[("has_view", Some(has_view)), ("is_on", Some(is_on)), ("may_set", Some(may_set))])])
}

#[tokio::test]
async fn another_node_gets_the_samples_and_a_few_nodes_name_their_sessions() {
    let request = about(OTHER_NODE, slow_storage(NODE));
    let busiest = || Ok(vec![row(&[("node", Some(NODE))])]);
    let answers = vec![may("t", "f", "t"), Ok(vec![]), busiest(), import(), Ok(vec![])];
    let (read, sent) = asked(&request, answers).await;
    assert_eq!(names(&read), ["nightly-import"]);
    let read = read.unwrap();
    assert!(read.work.matches_read(&read.context) && read.coverage.is_valid());
    assert_eq!([&sent[3], &sent[6]], [&show_all_nodes_sql(true), &show_all_nodes_sql(false)]);
    assert!(sent[4].contains("sum(sample_weight)") && sent[5].contains("gv$pg_stat_activity"), "{sent:?}");
    assert_eq!(sent.last(), Some(&format!("{OTHER_NODE},{NODE}")), "the one in trouble, and who worked there");

    // Nobody else worked there, and the session showed the views already.
    let (read, sent) = asked(&request, vec![may("t", "t", "f"), Ok(vec![]), Ok(vec![])]).await;
    assert!(read.unwrap().work.workers.is_empty() && !sent.iter().any(|sql| sql.contains("set_config")));
    assert_eq!(sent.last().map(String::as_str), Some(OTHER_NODE));
}

#[tokio::test]
async fn without_the_view_or_the_right_or_a_whole_answer_the_reason_is_told() {
    let request = about(OTHER_NODE, slow_storage(NODE));
    let refused = |answers| async { asked(&request, answers).await.0.err().unwrap() };
    let right = refused(vec![may("t", "f", "f")]).await;
    assert!(right.code == ErrorCode::PermissionDenied && right.message.contains("yb_enable_global_views"), "{right:?}");
    assert_eq!(refused(vec![may("f", "f", "t")]).await.code, ErrorCode::Unsupported);
    assert_eq!(refused(vec![may("t", "t", "f"), late()]).await.code, ErrorCode::Timeout);
    assert_eq!(refused(vec![may("t", "t", "f"), Ok(vec![]), late()]).await.code, ErrorCode::Timeout);

    let replies = server(&[]).into_iter().chain([may("t", "t", "f"), Ok(vec![]), import()]);
    let mut warned = Reader { replies: replies.collect(), warns_with: Some(5), ..Reader::default() };
    let endpoint = Endpoint { host: "h", port: 5433, grammar: culprit_yugabyte_portable::PROFILE.grammar() };
    let silent = capture(&mut warned, &endpoint, &request, Approval::default()).await.err().unwrap();
    assert_eq!(silent.code, CollectionStop::SourceUnavailable.error().code, "a silent node makes the answer a part");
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
        assert_eq!((refused.code, reader.calls.len()), (code, 2), "nobody lists an empty answer");
        assert_eq!(refused.message.contains("pg_read_all_stats"), code == ErrorCode::PermissionDenied);
    }
}
