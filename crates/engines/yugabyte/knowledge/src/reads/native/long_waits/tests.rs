use super::*;
use crate::{
    probe::{MAY_ASK_ALL_NODES_SQL, decode_probe},
    reads::fixture::{NODE, NOW, OTHER_NODE, Reader, probe, row},
};
use culprit_model::{
    DatabaseIdentity,
    coverage::{SourcePart, WhyPartial},
    error::{DatabaseCode, DatabaseFailure},
};
use culprit_protocol::{CollectionStop, text_query::Row};

const REQUEST: &str = "12345678-1111-2222-3333-444444444444";
const LIMITS: Limits = Limits { rows: 10, time: Duration::from_secs(2) };

fn server(compatibility: &'static str) -> Metadata {
    let answer =
        probe(&[("ash_request_ids", Some("t")), ("ash_sessions", Some("t")), ("compatibility", Some(compatibility))]);
    let probe = decode_probe(&answer, Some(NODE.into())).unwrap();
    let database = DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", "h", 5433, None);
    Metadata { probe, node: NODE.into(), backend: 777, database }
}

/// Forty seconds of the last minute. The clock of the fixture says 06:00.
fn sampled(node: &str, shown: &str) -> Row {
    sampled_of(REQUEST, node, shown)
}

fn sampled_of(request: &str, node: &str, shown: &str) -> Row {
    row(&[
        ("node", Some(node)),
        ("request", Some(request)),
        ("query", Some("-42")),
        ("session_on", Some(NODE)),
        ("shown", Some(shown)),
        ("process", Some("4711")),
        ("first", Some("2020-01-01T05:59:10Z")),
        ("last", Some("2020-01-01T05:59:50Z")),
    ])
}

fn may(has_view: &str, is_on: &str, may_set: &str) -> Result<Vec<Row>> {
    Ok(vec![row(&[("has_view", Some(has_view)), ("is_on", Some(is_on)), ("may_set", Some(may_set))])])
}

/// The nodes of a cluster with so many others beside the one that answers.
fn cluster(others: usize) -> Result<Vec<Row>> {
    let others = [OTHER_NODE.to_owned()].into_iter().chain((1..).map(|number| format!("{number:032x}"))).take(others);
    Ok([NODE.to_owned()].into_iter().chain(others).map(|node| row(&[("node", Some(&node))])).collect())
}

struct Said {
    result: Result<(Vec<NativeCounterSet>, Option<SourcePart>)>,
    sent: Vec<String>,
    /// How many nodes each question was for.
    asked: Vec<usize>,
    nodes: Others,
}

impl Said {
    fn of_the_wait(&self, name: &str) -> Option<&str> {
        let (rows, _) = self.result.as_ref().unwrap();
        let [wait] = rows.as_slice() else { panic!("{rows:?}") };
        wait.properties.get(name).map(String::as_str)
    }
}

async fn asked(replies: Vec<Result<Vec<Row>>>, change: impl FnOnce(&mut Reader), mut nodes: Others) -> Said {
    let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
    change(&mut reader);
    let result = read(&mut reader, &server("150002"), &LIMITS, &mut nodes).await;
    assert!(reader.replies.is_empty() || result.is_err(), "it asked less than it should");
    let asked = reader.values.iter().filter_map(|values| match values {
        ArrayParameter::Text(values) => values.get(3).map(|nodes| nodes.split(',').count()),
        _ => None,
    });
    Said { result, asked: asked.collect(), sent: reader.calls, nodes }
}

#[tokio::test]
async fn nobody_asks_all_nodes_if_this_one_knows_the_reason() {
    for rows in [vec![], vec![sampled(NODE, "slow-disk"), sampled(NODE, "StorageFlush")]] {
        let is_quiet = rows.is_empty();
        let said = asked(vec![Ok(rows)], |_| {}, Others::default()).await;
        assert_eq!(said.sent.len(), 1);
        assert_eq!(said.result.as_ref().unwrap().0.is_empty(), is_quiet);
        assert_eq!(said.result.unwrap().1, None);
    }
}

#[tokio::test]
async fn all_nodes_say_where_the_storage_is_slow_and_the_session_is_as_before() {
    let here = || Ok(vec![sampled(NODE, "TableRead")]);
    let there = || Ok(vec![sampled(OTHER_NODE, "slow-disk")]);
    let said =
        asked(vec![here(), may("t", "f", "t"), cluster(1), Ok(vec![]), there(), Ok(vec![])], |_| {}, Others::default())
            .await;
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE));
    assert_eq!(said.sent[1], MAY_ASK_ALL_NODES_SQL);
    assert_eq!([&said.sent[3], &said.sent[5]], [&show_all_nodes_sql(true), &show_all_nodes_sql(false)]);
    assert!(said.sent[4].contains("gv$yb_active_session_history"));

    let said = asked(vec![here(), may("t", "t", "f"), cluster(1), there()], |_| {}, Others::default()).await;
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE), "its sessions show all nodes anyway");

    let said = asked(vec![here(), may("t", "t", "f"), cluster(1), Ok(vec![])], |_| {}, Others::default()).await;
    assert!(said.result.unwrap().0.is_empty(), "no node saw a call that waited, so the request just works");
}

#[tokio::test]
async fn without_an_answer_of_all_nodes_the_reason_stays_open() {
    let here = || Ok(vec![sampled(NODE, "TableRead")]);
    let late = || Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("57014")));
    let one_hangs = Others { one_hangs: true, ..Others::default() };
    let now = UtcInstant::parse(NOW).unwrap();
    for (replies, nodes, expected, silent) in [
        (vec![here(), may("f", "f", "f")], Others::default(), "no-view", false),
        (vec![here(), may("t", "f", "f")], Others::default(), "not-allowed", false),
        (vec![here()], one_hangs, "one-hangs", false),
        (
            vec![here(), may("t", "f", "t"), cluster(1), Ok(vec![]), late(), Ok(vec![])],
            Others::default(),
            "no-answer",
            true,
        ),
        (
            vec![here(), may("t", "t", "f"), cluster(1), Ok(vec![sampled(OTHER_NODE, "slow-disk"); 11])],
            Others::default(),
            "no-answer",
            true,
        ),
    ] {
        let said = asked(replies, |_| {}, nodes).await;
        assert_eq!((said.of_the_wait("not-known-because"), said.of_the_wait("waited-for")), (Some(expected), None));
        assert_eq!(said.nodes.silent_since, silent.then(|| now.clone()), "{expected}");
        let ran_out_of_time = said.sent.last().is_some_and(|sql| *sql == show_all_nodes_sql(false));
        assert_eq!(said.nodes.were_late, ran_out_of_time, "{expected}: only such an answer has cost its whole time");
        let can_end = matches!(expected, "no-view" | "not-allowed");
        let missing = (!can_end).then_some(SourcePart::Because(WhyPartial::SilentMembers));
        assert_eq!(said.result.unwrap().1, missing, "{expected}: only an answer may end what an answer has opened");
    }
    let warned = vec![here(), may("t", "t", "f"), cluster(1), Ok(vec![sampled(OTHER_NODE, "slow-disk")])];
    let said = asked(warned, |reader| reader.warns_with = Some(4), Others::default()).await;
    assert_eq!(said.of_the_wait("not-known-because"), Some("no-answer"), "the server says that a node is missing");
}

/// One question to all of them would take a second and a half in a cluster of 18, and a limit of its own for each node
/// would make the read too long.
#[tokio::test]
async fn a_few_nodes_at_a_time_get_the_question_and_never_this_one() {
    for (others, expected) in [
        (0, vec![]),
        (1, vec![1]),
        (4, vec![4]),
        (5, vec![4, 1]),
        (17, vec![4, 4, 4, 4, 1]),
        (20, vec![4; 5]),
        (21, vec![5, 5, 5, 5, 1]),
        (99, vec![20, 20, 20, 20, 19]),
    ] {
        let mut replies = vec![Ok(vec![sampled(NODE, "TableRead")]), may("t", "t", "f"), cluster(others)];
        replies.extend(expected.iter().map(|_| Ok(vec![])));
        let said = asked(replies, |_| {}, Others::default()).await;
        assert_eq!(said.asked, expected, "{others} others");
        assert!(said.result.unwrap().0.is_empty(), "all of them said that they saw no long call");
    }
}

#[tokio::test]
async fn a_silent_node_ends_the_questions_and_what_others_saw_before_still_counts() {
    let here = || Ok(vec![sampled(NODE, "TableRead"), sampled_of(&REQUEST.replace('1', "7"), NODE, "TableRead")]);
    let refused =
        || Err(Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state("XX000")));
    let replies = vec![
        here(),
        may("t", "t", "f"),
        cluster(17),
        Ok(vec![sampled(OTHER_NODE, "slow-disk")]),
        Ok(vec![]),
        refused(),
    ];
    let said = asked(replies, |_| {}, Others::default()).await;
    assert_eq!(said.asked, [4, 4, 4], "the last two groups could only end the same way");
    let (rows, part) = said.result.unwrap();
    let reasons =
        rows.iter().map(|row| ["slow-node", "not-known-because"].map(|name| row.properties.get(name).cloned()));
    // Nobody knows the reason of the second one, but the slow node could be it.
    let slow = || Some(OTHER_NODE.to_owned());
    let expected = [[slow(), None], [slow(), Some("no-answer".to_owned())]];
    assert_eq!(reasons.collect::<Vec<_>>(), expected);
    assert_eq!(part, Some(SourcePart::Because(WhyPartial::SilentMembers)));
    assert!(said.nodes.silent_since.is_some() && !said.nodes.were_late);
}

/// Measured in a cluster of 18 with the collector's limit. Healthy nodes answer all five questions, and overloaded ones take
/// hardly longer together than one question may.
#[test]
fn no_question_starts_that_would_end_long_after_the_time_for_all_of_them() {
    let ms = Duration::from_millis;
    for (each, asked) in [(230, 5), (302, 5), (452, 3), (820, 2), (1_041, 1), (1_380, 1)] {
        let started = (0..5).take_while(|before| has_time(ms(each) * *before, ms(each) * (*before).min(1), ms(1_500)));
        assert_eq!(started.count(), asked, "{each} ms each");
    }
}

#[tokio::test]
async fn nobody_asks_further_nodes_when_the_time_for_all_of_them_is_over() {
    let replies = [Ok(vec![sampled(NODE, "TableRead")]), may("t", "t", "f"), cluster(5)];
    let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
    let limits = Limits { time: Duration::ZERO, ..LIMITS };
    let (rows, _) = read(&mut reader, &server("150002"), &limits, &mut Others::default()).await.unwrap();
    assert_eq!(rows[0].properties["not-known-because"], "no-answer");
}

#[tokio::test]
async fn a_lost_session_and_a_caller_who_left_end_the_read() {
    let here = || Ok(vec![sampled(NODE, "TableRead")]);
    let stopped = vec![here(), may("t", "t", "f"), cluster(1), Err(CollectionStop::Cancelled.error())];
    assert!(asked(stopped, |_| {}, Others::default()).await.result.is_err());
    let late = Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("57014")));
    let lost = vec![here(), may("t", "t", "f"), cluster(1), late];
    assert!(asked(lost, |reader| reader.replace_after = Some(4), Others::default()).await.result.is_err());
}

#[tokio::test]
async fn an_older_server_isn_t_asked_what_it_doesn_t_know() {
    let mut reader = Reader { replies: [Ok(vec![sampled(NODE, "TableRead")])].into(), ..Reader::default() };
    let (rows, _) = read(&mut reader, &server("110002"), &LIMITS, &mut Others::default()).await.unwrap();
    assert_eq!(rows[0].properties["not-known-because"], "no-view");

    let mut old = server("110002");
    old.probe.ash_requests = crate::probe::AshRequests::Unknown;
    let refused = read(&mut Reader::default(), &old, &LIMITS, &mut Others::default()).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unsupported);
}

/// The longest waits come first, so a cut list still opens an incident. It never closes one.
#[tokio::test]
async fn a_list_without_room_for_all_says_so() {
    let mut reader = Reader { replies: [Ok(vec![sampled(NODE, "slow-disk"); 11])].into(), ..Reader::default() };
    let (rows, missing) = read(&mut reader, &server("150002"), &LIMITS, &mut Others::default()).await.unwrap();
    assert_eq!((rows.len(), missing), (1, Some(SourcePart::FirstRows { of: None })));
}

/// Without their names in the question, no node says anything about the shorter waits.
#[tokio::test]
async fn a_question_without_room_for_all_requests_says_so() {
    for (requests, missing) in [(MOST_ASKED, None), (MOST_ASKED + 1, Some(SourcePart::FirstRows { of: None }))] {
        let request = |n: usize| sampled_of(&format!("{:08x}-1111-2222-3333-444444444444", n + 1), NODE, "TableRead");
        let replies = [Ok((0..requests).map(request).collect()), may("t", "t", "f"), cluster(1), Ok(vec![])];
        let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
        let limits = Limits { rows: 200, ..LIMITS };
        let (rows, part) = read(&mut reader, &server("150002"), &limits, &mut Others::default()).await.unwrap();
        assert_eq!((rows.len(), part), (0, missing), "{requests} requests");
    }
}

/// One node that hangs costs the whole time limit of the question, and it can hang for long.
#[tokio::test]
async fn nodes_that_did_not_answer_are_asked_again_after_half_an_hour() {
    let here = || Ok(vec![sampled(NODE, "TableRead")]);
    let since = |at: &str| Others { silent_since: Some(UtcInstant::parse(at).unwrap()), ..Others::default() };
    let rests = asked(vec![here()], |_| {}, since("2020-01-01T05:30:01Z")).await;
    assert_eq!((rests.sent.len(), rests.of_the_wait("not-known-because")), (1, Some("rests")));
    assert_eq!(rests.nodes, since("2020-01-01T05:30:01Z"), "a read that doesn't ask doesn't make the rest longer");
    let again =
        asked(vec![here(), may("t", "t", "f"), cluster(1), Ok(vec![])], |_| {}, since("2020-01-01T05:30:00.000003Z"))
            .await;
    assert_eq!((again.sent.len(), again.nodes), (4, Others::default()));
}
