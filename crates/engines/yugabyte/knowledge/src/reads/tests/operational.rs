//! What a node and its cluster say about themselves. Its sources share one capture, and each can be missing alone.
use super::*;
use crate::reads::operational::Operational;

const LIMIT: &CollectionBudget = &<Operational as Listed>::DECLARED.limit;

/// A node of the newest release, or this one.
fn session(server: Row, limit: &CollectionBudget) -> Session {
    Session::new(&server, &Operational::recordings()[0], limit)
}

pub(super) async fn capture(session: &mut Session, budget: CollectionBudget) -> Result<Vec<SnapshotScope>> {
    let mut capture = OperationalCapture::new(HOST.into(), PORT, budget);
    capture.describe(session, Approval::default()).await?;
    capture.begin(session).await?;
    capture.take_rows()?;
    Ok(capture.recheck(session, Approval::default()).await?.scopes)
}

#[tokio::test]
async fn a_history_that_shows_only_the_login_s_own_work_says_so() {
    // The oldest maintained release names the requests of its samples too.
    let expected = [(true, true), (true, true), (true, false), (false, false)];
    for (server, (sees_all, names_requests)) in servers().into_iter().zip(expected) {
        let budget = CollectionBudget::default();
        let scopes = capture(&mut session(server, &budget), budget).await.unwrap();
        let state = |name: &str| {
            scopes.iter().find_map(|scope| match scope {
                SnapshotScope::Available { source, failure, .. } if source == name => {
                    Some((scope.is_whole(), failure.clone()))
                }
                _ => None,
            })
        };
        let whole = Some((true, None));
        let expected =
            if sees_all { whole.clone() } else { Some((false, Some(SourceFailure::missing(rights::ALL_STATS)))) };
        assert_eq!(state("yb_active_session_history"), expected);
        // The old release has samples without the names of their requests, and the last server doesn't say what it has.
        assert_eq!(state("long-request-waits"), names_requests.then(|| expected.clone()).flatten());
        assert_eq!(state("yb_terminated_queries"), expected);
        assert_eq!(state("pg_stat_database"), whole);
    }
}

/// An incident can ask the node more, but only the same process. After a restart it has forgotten what it did.
#[tokio::test]
async fn the_operational_read_keeps_which_node_answered_and_since_when_it_runs() {
    let since = |started| probe(&[("started", Some(started))]);
    for (started, unchanged) in [(BACKEND, true), (REQUEST, false)] {
        let mut session = session(since(BACKEND), &CollectionBudget::default());
        let mut capture = OperationalCapture::new(HOST.into(), PORT, CollectionBudget::default());
        let header = capture.describe(&mut session, Approval::default()).await.unwrap();
        let node = header.execution.unwrap();
        assert!(node.names_its_server(false));
        assert_eq!(node.observed_from, culprit_model::time::canonical_time(&header.observed_from).unwrap());
        capture.begin(&mut session).await.unwrap();
        capture.take_rows().unwrap();
        session.answers = of_server(&since(started));
        let check = capture.recheck(&mut session, Approval::default()).await.unwrap();
        assert_eq!(check.unchanged, unchanged);
        assert_eq!(check.execution.map(|after| after.partition), unchanged.then_some(node.partition));
    }
}

/// A node waits 5 seconds for each other one, and then it says which one hangs. Why a request waited has two seconds, and
/// everything else has one.
#[tokio::test]
async fn only_the_questions_to_all_nodes_may_take_longer_than_a_second() {
    let mut session = session(servers()[0].clone(), LIMIT);
    capture(&mut session, LIMIT.clone()).await.unwrap();
    let asks_all = session.sent.iter().position(|sql| sql.contains("yb_servers_metrics()")).unwrap();
    assert_eq!(session.shortened[asks_all], None);
    assert!(LIMIT.statement_timeout_ms > 5_000);
    // Before it there are only the questions who the server is and which nodes there are, and after it the shorter limit.
    let with = |most: Option<u64>| {
        let most = most.map(std::time::Duration::from_secs);
        let sent = session.sent.iter().zip(&session.shortened).filter(|(_, limit)| **limit == most);
        sent.map(|(sql, _)| sql.as_str()).collect::<Vec<_>>()
    };
    let (whole_time, two_seconds) = (with(None), with(Some(2)));
    assert_eq!(whole_time.len(), 8, "{whole_time:#?}");
    let last = statement_limit_sql(std::time::Duration::from_secs(1));
    let (ends, waits) = two_seconds.split_last().unwrap();
    assert_eq!((waits.len(), *ends), (10, last.as_str()), "{two_seconds:#?}");
    let about_waits = ["yb_active_session_history", "yb_enable", "yb_servers()"];
    assert!(waits.iter().all(|sql| about_waits.iter().any(|name| sql.contains(name))), "{waits:#?}");
    // Of the statements around the questions to other nodes, each one ends at its own limit.
    let end_late = session.sent.iter().zip(&session.answered_after).filter(|(_, after)| !after.is_zero());
    let end_late = end_late.map(|(sql, _)| sql).collect::<Vec<_>>();
    let (resources, waits) = end_late.split_first().unwrap();
    assert!(resources.contains("yb_servers_metrics()"));
    assert!(waits.len() == 5 && waits.iter().all(|sql| sql.contains("gv$yb_active_session_history\" WHERE")));
}

/// One that says nothing about its memory, or says it only after two seconds, would cost the question to the samples of all
/// nodes its whole time as well.
#[tokio::test]
async fn nobody_waits_twice_for_a_node_that_gives_no_answer_or_a_late_one() {
    for (silent, answered_at, expected) in [
        (false, NOW, true),
        (true, NOW, false),
        (false, "2020-01-01T06:00:02.000002Z", true),
        (false, "2020-01-01T06:00:02.000003Z", false),
    ] {
        let mut session = Session { answered_at, ..session(servers()[0].clone(), LIMIT) };
        if silent {
            let nothing = row(&[("uuid", Some(NODE)), ("status", Some("Error"))]);
            session.answers = Answers::default().to(["yb_servers_metrics()"], [nothing]).or(session.answers);
        }
        capture(&mut session, LIMIT.clone()).await.unwrap();
        let asks_all = session.sent.iter().any(|sql| sql.contains("gv$yb_active_session_history"));
        assert_eq!(asks_all, expected, "silent: {silent}, answered at {answered_at}");
    }
}

#[tokio::test]
async fn only_the_source_that_the_node_warned_about_is_not_whole() {
    for warns_at in [None, Some("FROM pg_catalog.pg_stat_database")] {
        let mut session = Session { warns_at, ..session(servers()[0].clone(), LIMIT) };
        let scopes = capture(&mut session, LIMIT.clone()).await.unwrap();
        let not_whole = scopes.iter().filter(|scope| !scope.is_whole()).map(SnapshotScope::source);
        assert_eq!(not_whole.collect::<Vec<_>>(), Vec::from_iter(warns_at.map(|_| "pg_stat_database")));
    }
}

/// A node with a long history needs more than a second for it. What the other sources say still counts.
#[tokio::test]
async fn a_source_that_runs_out_of_time_is_missing_alone() {
    let sources = [
        ("yb_servers_metrics", "yb_servers_metrics()", 6),
        ("long-request-waits", "rpc_request_id", 2),
        ("pg_stat_database", "FROM pg_catalog.pg_stat_database", 1),
        ("yb_active_session_history", "AS weight", 1),
        ("yb_terminated_queries", "yb_terminated_queries", 1),
    ];
    for (late, text, seconds) in sources {
        let mut session = session(servers()[0].clone(), LIMIT);
        let mut capture = OperationalCapture::new(HOST.into(), PORT, LIMIT.clone());
        capture.describe(&mut session, Approval::default()).await.unwrap();
        session.late = vec![text];
        capture.begin(&mut session).await.unwrap_or_else(|error| panic!("{late}: {error:?}"));
        session.late.clear();
        // A node that hangs would also cost the question to the samples of all nodes its whole time.
        let asks_all = session.sent.iter().any(|sql| sql.contains("gv$yb_active_session_history"));
        assert_eq!(asks_all, !matches!(late, "yb_servers_metrics" | "long-request-waits"), "without {late}");
        assert!(capture.take_rows().unwrap().iter().all(|row| row.source != late));
        let read = capture.recheck(&mut session, Approval::default()).await.unwrap();
        assert!(read.unchanged, "without {late}");
        assert_eq!(read.scopes.iter().map(SnapshotScope::source).collect::<Vec<_>>(), sources.map(|(name, ..)| name));
        for scope in &read.scopes {
            let failure = match scope {
                SnapshotScope::Unavailable { failure, .. } => Some(failure.clone()),
                _ => None,
            };
            let expected = SourceFailure::not_in_time(std::time::Duration::from_secs(seconds));
            assert_eq!(failure, (scope.source() == late).then_some(expected), "{} without {late}", scope.source());
        }
    }
}

/// The question at the end says whether all of this comes from one node. Without its answer no row would count.
#[tokio::test]
async fn after_two_late_sources_the_read_asks_for_no_third_one() {
    use std::time::Duration;
    let late = |limit: Duration| Some(SourceFailure::not_in_time(limit));
    let (longest, second) = (Duration::from_millis(LIMIT.statement_timeout_ms.into()), Duration::from_secs(1));
    let not_asked = || Some(SourceFailure::after_slow_parts());
    let database = "FROM pg_catalog.pg_stat_database";
    for (texts, expected) in [
        (
            vec!["yb_servers_metrics()", "yb_active_session_history", database],
            [late(longest), late(second), not_asked(), not_asked(), not_asked()],
        ),
        // Without the answer of all nodes this one still says that a request waited, so the source isn't missing.
        (vec!["gv$yb_active_session_history\" WHERE", database], [None, None, late(second), not_asked(), not_asked()]),
    ] {
        let mut session = session(servers()[0].clone(), LIMIT);
        let mut capture = OperationalCapture::new(HOST.into(), PORT, LIMIT.clone());
        capture.describe(&mut session, Approval::default()).await.unwrap();
        let before = session.sent.len();
        session.late = texts.clone();
        capture.begin(&mut session).await.unwrap();
        session.late.clear();
        let asked = |text: &str| session.sent[before..].iter().filter(|sql| sql.contains(text)).count();
        assert_eq!((asked("AS weight"), asked("yb_terminated_queries")), (0, 0), "{texts:?}");
        capture.take_rows().unwrap();
        let read = capture.recheck(&mut session, Approval::default()).await.unwrap();
        assert!(read.unchanged);
        let reasons = read.scopes.iter().map(|scope| match scope {
            SnapshotScope::Unavailable { failure, .. } => Some(failure.clone()),
            _ => None,
        });
        assert_eq!(reasons.collect::<Vec<_>>(), expected, "{texts:?}");
    }
}

/// Whichever of them run out of time, the question at the end has time as well. A collector without a setting of its own
/// gives each statement 1.5 seconds, and a node that waits for the others can answer long after that.
#[tokio::test]
async fn no_choice_of_late_statements_uses_up_the_time_of_the_read() {
    let own = LIMIT.clone();
    let shipped = CollectionBudget { statement_timeout_ms: 1_500, ..own.clone() };
    for (limit, expected) in [(own, 7_700), (shipped, 6_600)] {
        assert_eq!(longest_with_late_statements(&limit).await, std::time::Duration::from_millis(expected));
        assert!(expected < u64::from(limit.total_timeout_ms));
    }
}

async fn longest_with_late_statements(limit: &CollectionBudget) -> std::time::Duration {
    use culprit_protocol::slow_source::until_the_server_ends_it;
    use std::time::Duration;
    let longest = Duration::from_millis(limit.statement_timeout_ms.into());
    let texts = [
        "yb_servers_metrics()",
        "AS stretch",
        "gv$yb_active_session_history\" WHERE",
        "FROM pg_catalog.pg_stat_database",
        "AS weight",
        "yb_terminated_queries",
    ];
    let mut most = Duration::ZERO;
    for choice in 0..1_u32 << texts.len() {
        let mut session = session(servers()[0].clone(), limit);
        let mut capture = OperationalCapture::new(HOST.into(), PORT, limit.clone());
        capture.describe(&mut session, Approval::default()).await.unwrap();
        let before = session.sent.len();
        session.late = texts.iter().enumerate().filter(|(n, _)| choice & 1 << n != 0).map(|(_, text)| *text).collect();
        capture.begin(&mut session).await.unwrap();
        let limits = session.shortened[before..].iter().zip(&session.answered_after[before..]);
        let sent = session.sent[before..].iter().zip(limits);
        let late = sent.filter(|(sql, _)| session.late.iter().any(|text| sql.contains(text)));
        let needed: Duration = late
            .map(|(_, (most, answered_after))| until_the_server_ends_it(most.unwrap_or(longest).max(*answered_after)))
            .sum();
        most = most.max(needed);
    }
    most
}
