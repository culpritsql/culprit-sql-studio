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
const TIME: Duration = Duration::from_secs(2);

/// A quiet cluster has just said in less than a second how busy it is.
const fn limits() -> Limits {
    Limits { rows: 10, time: TIME, left: Duration::from_millis(7_600) }
}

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

/// A request of this node that waited, and a cluster with so many others. The login sees all of them anyway. If each gets a
/// question of its own, the shorter limit for those comes first.
fn until_the_questions(others: usize) -> Vec<Result<Vec<Row>>> {
    let mut replies = vec![Ok(vec![sampled(NODE, "TableRead")]), may("t", "t", "f"), cluster(others)];
    if (1..=MOST_QUESTIONS).contains(&others) {
        replies.push(Ok(vec![]));
    }
    replies
}

fn late() -> Result<Vec<Row>> {
    Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("57014")))
}

fn refused() -> Result<Vec<Row>> {
    Err(Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state("XX000")))
}

fn other(number: usize) -> NodeId {
    NodeId::parse(&if number == 0 { OTHER_NODE.to_owned() } else { format!("{number:032x}") }).unwrap()
}

/// It gave no answer so often in a row, and the last time was then.
fn silent(number: usize, times: u32, asked: &str) -> (NodeId, Silence) {
    (other(number), Silence { asked: UtcInstant::parse(asked).unwrap(), within: FOR_A_SOURCE, times })
}

fn after(silent: impl IntoIterator<Item = (NodeId, Silence)>) -> Others {
    Others { silent: silent.into_iter().collect(), ..Others::default() }
}

struct Said {
    result: Result<(Vec<NativeCounterSet>, Option<SourcePart>)>,
    sent: Vec<String>,
    /// Which nodes each question was for.
    nodes_of: Vec<Vec<NodeId>>,
    nodes: Others,
}

impl Said {
    fn of_the_wait(&self, name: &str) -> Option<&str> {
        let (rows, _) = self.result.as_ref().unwrap();
        let [wait] = rows.as_slice() else { panic!("{rows:?}") };
        wait.properties.get(name).map(String::as_str)
    }

    /// The names of these nodes, if there was no question for them.
    fn without_a_question(&self, nodes: impl IntoIterator<Item = NodeId>) -> Option<String> {
        let asked = self.nodes_of.concat();
        let nodes: BTreeSet<_> = nodes.into_iter().filter(|node| !asked.contains(node)).collect();
        Some(nodes.iter().map(NodeId::as_str).collect::<Vec<_>>().join(",")).filter(|names| !names.is_empty())
    }

    /// How many nodes each question was for.
    fn asked(&self) -> Vec<usize> {
        self.nodes_of.iter().map(Vec::len).collect()
    }
}

async fn asked(replies: Vec<Result<Vec<Row>>>, change: impl FnOnce(&mut Reader), nodes: Others) -> Said {
    asked_within(limits(), replies, change, nodes).await
}

async fn asked_within(
    mut limits: Limits,
    replies: Vec<Result<Vec<Row>>>,
    change: impl FnOnce(&mut Reader),
    mut nodes: Others,
) -> Said {
    let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
    change(&mut reader);
    let result = read(&mut reader, &server("150002"), &mut limits, &mut nodes).await;
    assert!(reader.replies.is_empty() || result.is_err(), "it asked less than it should");
    let nodes_of = reader.values.iter().filter_map(|values| match values {
        ArrayParameter::Text(values) => {
            values.get(3).map(|nodes| nodes.split(',').map(|node| NodeId::parse(node).unwrap()).collect())
        }
        _ => None,
    });
    Said { result, nodes_of: nodes_of.collect(), sent: reader.calls, nodes }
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
    let replies = vec![here(), may("t", "f", "t"), cluster(1), Ok(vec![]), Ok(vec![]), there(), Ok(vec![])];
    let said = asked(replies, |_| {}, Others::default()).await;
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE));
    assert_eq!(said.sent[1], MAY_ASK_ALL_NODES_SQL);
    assert_eq!([&said.sent[3], &said.sent[6]], [&show_all_nodes_sql(true), &show_all_nodes_sql(false)]);
    assert_eq!(said.sent[4], crate::family::session::statement_limit_sql(FOR_A_SOURCE));
    assert!(said.sent[5].contains("gv$yb_active_session_history"));

    let answers = |answer| until_the_questions(1).into_iter().chain([answer]).collect();
    let said = asked(answers(there()), |_| {}, Others::default()).await;
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE), "its sessions show all nodes anyway");

    let said = asked(answers(Ok(vec![])), |_| {}, Others::default()).await;
    assert!(said.result.unwrap().0.is_empty(), "no node saw a call that waited, so the request just works");
}

#[tokio::test]
async fn without_an_answer_of_all_nodes_the_reason_stays_open() {
    let here = || Ok(vec![sampled(NODE, "TableRead")]);
    for (right, expected) in [(may("f", "f", "f"), "no-view"), (may("t", "f", "f"), "not-allowed")] {
        let said = asked(vec![here(), right], |_| {}, Others::default()).await;
        assert_eq!((said.of_the_wait("not-known-because"), said.of_the_wait("waited-for")), (Some(expected), None));
        assert_eq!((said.of_the_wait("silent-nodes"), &said.nodes), (None, &Others::default()), "{expected}");
        assert_eq!(said.result.unwrap().1, None, "{expected}: no later read knows more");
    }
    // The server ends the question, refuses it, or says that it skips the node.
    for (answer, is_late, warns_with) in [(late(), true, None), (refused(), false, None), (Ok(vec![]), false, Some(5))]
    {
        let replies = until_the_questions(1).into_iter().chain([answer]).collect();
        let said = asked(replies, |reader| reader.warns_with = warns_with, Others::default()).await;
        assert_eq!((said.of_the_wait("not-known-because"), said.of_the_wait("waited-for")), (Some("no-answer"), None));
        assert_eq!(said.of_the_wait("silent-nodes"), Some(format!("{OTHER_NODE} {NOW} 1000").as_str()));
        assert_eq!((&said.nodes.silent, said.nodes.were_late), (&after([silent(0, 1, NOW)]).silent, is_late));
        let part = Some(SourcePart::Because(WhyPartial::SilentMembers));
        assert_eq!(said.result.unwrap().1, part, "only an answer may end what an answer has opened");
    }
}

#[tokio::test]
async fn an_answer_without_room_for_all_rows_counts_as_far_as_it_goes() {
    let answer = Ok(vec![sampled(OTHER_NODE, "slow-disk"); 11]);
    let said = asked(until_the_questions(1).into_iter().chain([answer]).collect(), |_| {}, Others::default()).await;
    assert_eq!((said.of_the_wait("slow-node"), said.of_the_wait("silent-nodes")), (Some(OTHER_NODE), None));
    assert_eq!(said.nodes, Others::default());
    assert_eq!(said.result.unwrap().1, Some(SourcePart::Because(WhyPartial::SilentMembers)));
}

/// One question to all of them would take a second and a half in a cluster of 18, and a question for each of those nodes would
/// make the read too long.
#[tokio::test]
async fn each_node_of_a_small_cluster_has_a_question_of_its_own_and_this_one_never_has() {
    for (others, expected) in [
        (0, vec![]),
        (1, vec![1]),
        (5, vec![1; 5]),
        (6, vec![4, 2]),
        (17, vec![4, 4, 4, 4, 1]),
        (20, vec![4; 5]),
        (21, vec![5, 5, 5, 5, 1]),
        (99, vec![20, 20, 20, 20, 19]),
    ] {
        let answers = expected.iter().map(|_| Ok(vec![]));
        let said =
            asked(until_the_questions(others).into_iter().chain(answers).collect(), |_| {}, Others::default()).await;
        assert_eq!(said.asked(), expected, "{others} others");
        assert_eq!(said.nodes_of.concat().into_iter().collect::<BTreeSet<_>>().len(), others, "each of them once");
        assert!(!said.nodes_of.concat().iter().any(|node| node.as_str() == NODE));
        assert!(said.result.unwrap().0.is_empty(), "all of them said that they saw no long call");
    }
}

/// The node with the slow storage is somewhere behind a silent one in the list, and its answer has to count.
#[tokio::test]
async fn a_silent_node_costs_only_its_own_answer() {
    let slow = || Ok(vec![sampled(other(4).as_str(), "slow-disk")]);
    for (third, is_late) in [(late(), true), (refused(), false)] {
        let answers = [Ok(vec![]), Ok(vec![]), third, slow(), Ok(vec![])];
        let said = asked(until_the_questions(5).into_iter().chain(answers).collect(), |_| {}, Others::default()).await;
        assert_eq!(said.asked(), [1; 5], "late: {is_late}");
        let silent_one = &said.nodes_of[2][0];
        assert_eq!(said.of_the_wait("slow-node"), Some(other(4).as_str()));
        assert_eq!(said.of_the_wait("silent-nodes"), Some(format!("{} {NOW} 1000", silent_one.as_str()).as_str()));
        assert_eq!(said.of_the_wait("unasked-nodes"), None, "each of them had its question");
        assert_eq!(said.nodes.silent.keys().collect::<Vec<_>>(), [silent_one]);
        assert_eq!(said.nodes.were_late, is_late);
    }
    // Nobody else saw a long call, and that's all that the others can say.
    let answers = [Ok(vec![]), late(), Ok(vec![])];
    let said = asked(until_the_questions(3).into_iter().chain(answers).collect(), |_| {}, Others::default()).await;
    assert_eq!(said.of_the_wait("not-known-because"), Some("only-silent-nodes"));
}

/// Each node that hangs takes three seconds, and the read has ten for everything. If one of them has just kept another
/// question waiting for five, there's only time for one more.
#[tokio::test]
async fn no_question_starts_without_time_for_a_node_that_hangs() {
    for (left, asks) in [(7_600, 2), (6_500, 2), (5_900, 1), (3_400, 1), (2_900, 0)] {
        let answers = (0..asks).map(|_| late());
        let limits = Limits { left: Duration::from_millis(left), ..limits() };
        let replies = until_the_questions(5).into_iter().chain(answers).collect();
        let said = asked_within(limits, replies, |_| {}, Others::default()).await;
        assert_eq!((said.asked().len(), said.nodes.silent.len()), (asks, asks), "{left} ms left");
        assert_eq!(said.of_the_wait("not-known-because"), Some("no-answer"), "nobody asked the others");
        let others = said.without_a_question((0..5).map(other)).unwrap();
        assert_eq!(said.of_the_wait("unasked-nodes"), Some(others.as_str()), "{left} ms left");
    }
}

/// So its silence can't keep the question from a node that has the answer.
#[tokio::test]
async fn a_node_that_was_late_the_last_time_is_asked_after_the_others() {
    let before = [silent(1, 1, "2020-01-01T05:55:00Z"), silent(2, 0, "2020-01-01T05:55:00Z")];
    let answers = [Ok(vec![]), Ok(vec![sampled(OTHER_NODE, "slow-disk")]), Ok(vec![]), late()];
    let said = asked(until_the_questions(4).into_iter().chain(answers).collect(), |_| {}, after(before)).await;
    assert_eq!(said.nodes_of.concat()[2..], [other(2), other(1)]);
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE));
    assert_eq!(said.nodes.silent, after([silent(1, 2, NOW)]).silent);
}

/// A node that is only busy can be late, and it may not be left out while the trouble goes on.
#[tokio::test]
async fn a_node_rests_only_after_two_reads_in_a_row_without_an_answer_and_only_for_the_next_one() {
    let answers = |answer| until_the_questions(1).into_iter().chain([answer]).collect::<Vec<_>>();
    for (times, last, is_asked) in [
        (1, "2020-01-01T05:55:00Z", true),
        (2, "2020-01-01T05:55:00Z", false),
        (2, "2020-01-01T05:51:00.000004Z", false),
        (2, "2020-01-01T05:51:00Z", true),
        (7, "2020-01-01T05:55:00Z", false),
        (7, "2020-01-01T05:50:00Z", true),
    ] {
        let before = || after([silent(0, times, last)]);
        if !is_asked {
            let here = vec![Ok(vec![sampled(NODE, "TableRead")]), may("t", "f", "t"), cluster(1)];
            let said = asked(here, |_| {}, before()).await;
            assert_eq!((said.asked(), &said.nodes), (vec![], &before()), "{times} times, the last one at {last}");
            let named = said.of_the_wait("silent-nodes").unwrap();
            assert!(named.starts_with(OTHER_NODE) && named.ends_with(" 1000"), "{named}");
            continue;
        }
        let said = asked(answers(late()), |_| {}, before()).await;
        assert_eq!(said.nodes.silent, after([silent(0, times + 1, NOW)]).silent, "{times} times");
        let said = asked(answers(Ok(vec![])), |_| {}, before()).await;
        assert_eq!(said.nodes, Others::default(), "after one answer it begins anew");
    }
}

/// Another question of the same read has just shown that, and it has the name.
#[tokio::test]
async fn a_node_that_does_not_even_say_how_busy_it_is_is_left_out_of_this_read_alone() {
    let nodes = Others { hang: [other(1)].into(), ..after([silent(1, 1, "2020-01-01T05:55:00Z")]) };
    let mut replies = until_the_questions(3);
    replies.extend([Ok(vec![]), Ok(vec![sampled(OTHER_NODE, "slow-disk")])]);
    let said = asked(replies, |_| {}, nodes.clone()).await;
    assert!(!said.nodes_of.concat().contains(&other(1)));
    assert_eq!((said.asked(), &said.nodes), (vec![1, 1], &nodes), "its silence here isn't one more in a row");
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE));
    assert_eq!(said.of_the_wait("silent-nodes"), Some(format!("{} {NOW}", other(1).as_str()).as_str()));
}

/// With four nodes in a question, nobody knows which one gave no answer. So nobody is named, and the next read finds it out.
#[tokio::test]
async fn the_nodes_of_a_question_without_an_answer_are_asked_one_by_one_in_the_next_read() {
    let here = || Ok(vec![sampled(NODE, "TableRead"), sampled_of(&REQUEST.replace('1', "7"), NODE, "TableRead")]);
    let slow = || Ok(vec![sampled(OTHER_NODE, "slow-disk")]);
    let mut first_of = vec![];
    for (third, asks) in [(late(), vec![4, 4, 4]), (refused(), vec![4, 4, 4, 4, 1])] {
        let mut replies = vec![here(), may("t", "t", "f"), cluster(17), Ok(vec![]), Ok(vec![]), third];
        replies.extend(asks.iter().skip(3).map(|_| slow()));
        let said = asked(replies, |_| {}, Others::default()).await;
        assert_eq!(said.asked(), asks);
        let in_doubt = said.nodes_of[2].clone();
        let others = said.without_a_question((0..17).map(other));
        assert!(said.nodes.silent.values().all(|silence| silence.times == 0));
        assert_eq!(said.nodes.silent.keys().collect::<Vec<_>>(), in_doubt.iter().collect::<Vec<_>>());
        let (rows, part) = said.result.unwrap();
        assert!(rows.iter().all(|row| !row.properties.contains_key("silent-nodes")), "{rows:?}");
        let open = &rows.last().unwrap().properties;
        assert_eq!(open["not-known-because"], "no-answer");
        assert_eq!((open.get("unasked-nodes"), others.is_some()), (others.as_ref(), asks.len() < 5));
        assert_eq!(part, Some(SourcePart::Because(WhyPartial::SilentMembers)));
        first_of.push((in_doubt, said.nodes));
    }

    let (in_doubt, nodes) = first_of.remove(0);
    let mut replies = until_the_questions(17);
    replies.extend((0..4).map(|_| Ok(vec![])));
    replies.extend([Ok(vec![]), Ok(vec![]), late(), Ok(vec![]), slow()]);
    let said = asked(replies, |_| {}, Others { were_late: false, ..nodes }).await;
    assert_eq!(said.asked(), [4, 4, 4, 1, 1, 1, 1, 1], "four groups, and then the shorter limit");
    assert_eq!(said.nodes_of[4..].concat(), in_doubt);
    assert_eq!(said.of_the_wait("slow-node"), Some(OTHER_NODE));
    assert_eq!(
        said.nodes.silent.iter().map(|(node, silence)| (node, silence.times)).collect::<Vec<_>>(),
        [(&in_doubt[1], 1)]
    );
    assert_eq!(said.of_the_wait("silent-nodes"), Some(format!("{} {NOW} 1000", in_doubt[1].as_str()).as_str()));
}

/// Nine questions are the most, whatever the size of the cluster is.
#[tokio::test]
async fn so_many_nodes_in_doubt_are_asked_by_themselves_and_no_more() {
    let nodes = after((1..=20).map(|number| silent(number, 0, "2020-01-01T05:55:00Z")));
    let mut replies = until_the_questions(99);
    replies.extend((0..5).map(|_| Ok(vec![])));
    replies.push(Ok(vec![]));
    replies.extend((0..4).map(|_| Ok(vec![])));
    let said = asked(replies, |_| {}, nodes).await;
    assert_eq!(said.asked(), [16, 16, 16, 16, 15, 1, 1, 1, 1]);
    assert_eq!(said.nodes.silent.len(), 16, "the next reads ask the others");
    assert_eq!(said.of_the_wait("unasked-nodes"), said.without_a_question((0..99).map(other)).as_deref());
    assert_eq!(said.of_the_wait("not-known-because"), Some("no-answer"));
}

/// It can have left the cluster, and then nobody has to wait for it or to name it.
#[tokio::test]
async fn a_node_that_is_no_longer_in_the_cluster_is_forgotten() {
    let nodes = after([silent(3, 5, "2020-01-01T05:55:00Z")]);
    let said = asked(until_the_questions(1).into_iter().chain([Ok(vec![])]).collect(), |_| {}, nodes).await;
    assert_eq!(said.nodes, Others::default());
    assert!(said.result.unwrap().0.is_empty());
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
    let replies = [Ok(vec![sampled(NODE, "TableRead")]), may("t", "t", "f"), cluster(MOST_QUESTIONS + 1)];
    let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
    let mut limits = Limits { time: Duration::ZERO, ..limits() };
    let (rows, _) = read(&mut reader, &server("150002"), &mut limits, &mut Others::default()).await.unwrap();
    assert_eq!(rows[0].properties["not-known-because"], "no-answer");
}

#[tokio::test]
async fn a_lost_session_and_a_caller_who_left_end_the_read() {
    let ends_with = |answer| until_the_questions(1).into_iter().chain([answer]).collect::<Vec<_>>();
    let stopped = ends_with(Err(CollectionStop::Cancelled.error()));
    assert!(asked(stopped, |_| {}, Others::default()).await.result.is_err());
    let lost = asked(ends_with(late()), |reader| reader.replace_after = Some(5), Others::default()).await;
    assert!(lost.result.is_err());
}

#[tokio::test]
async fn an_older_server_isn_t_asked_what_it_doesn_t_know() {
    let mut reader = Reader { replies: [Ok(vec![sampled(NODE, "TableRead")])].into(), ..Reader::default() };
    let (rows, _) = read(&mut reader, &server("110002"), &mut limits(), &mut Others::default()).await.unwrap();
    assert_eq!(rows[0].properties["not-known-because"], "no-view");

    let mut old = server("110002");
    old.probe.ash_requests = crate::probe::AshRequests::Unknown;
    let refused = read(&mut Reader::default(), &old, &mut limits(), &mut Others::default()).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unsupported);
}

/// The longest waits come first, so a cut list still opens an incident. It never closes one.
#[tokio::test]
async fn a_list_without_room_for_all_says_so() {
    let mut reader = Reader { replies: [Ok(vec![sampled(NODE, "slow-disk"); 11])].into(), ..Reader::default() };
    let (rows, missing) = read(&mut reader, &server("150002"), &mut limits(), &mut Others::default()).await.unwrap();
    assert_eq!((rows.len(), missing), (1, Some(SourcePart::FirstRows { of: None })));
}

/// Without their names in the question, no node says anything about the shorter waits.
#[tokio::test]
async fn a_question_without_room_for_all_requests_says_so() {
    for (requests, missing) in [(MOST_ASKED, None), (MOST_ASKED + 1, Some(SourcePart::FirstRows { of: None }))] {
        let request = |n: usize| sampled_of(&format!("{:08x}-1111-2222-3333-444444444444", n + 1), NODE, "TableRead");
        let replies =
            [Ok((0..requests).map(request).collect()), may("t", "t", "f"), cluster(1), Ok(vec![]), Ok(vec![])];
        let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
        let mut limits = Limits { rows: 200, ..limits() };
        let (rows, part) = read(&mut reader, &server("150002"), &mut limits, &mut Others::default()).await.unwrap();
        assert_eq!((rows.len(), part), (0, missing), "{requests} requests");
    }
}

/// "The others saw nothing" is only true for the requests that they were asked about.
#[tokio::test]
async fn beside_a_silent_node_nobody_says_more_than_the_question_had_room_for() {
    for (requests, expected) in [(MOST_ASKED, "only-silent-nodes"), (MOST_ASKED + 1, "no-answer")] {
        let request = |n: usize| sampled_of(&format!("{:08x}-1111-2222-3333-444444444444", n + 1), NODE, "TableRead");
        let mut replies = vec![Ok((0..requests).map(request).collect()), may("t", "t", "f"), cluster(2), Ok(vec![])];
        replies.extend([late(), Ok(vec![])]);
        let mut reader = Reader { replies: replies.into(), replace_after: Some(usize::MAX), ..Reader::default() };
        let mut limits = Limits { rows: 200, ..limits() };
        let (rows, _) = read(&mut reader, &server("150002"), &mut limits, &mut Others::default()).await.unwrap();
        assert_eq!(rows.len(), requests);
        assert!(rows.iter().all(|row| row.properties["not-known-because"] == expected), "{requests} requests");
    }
}
