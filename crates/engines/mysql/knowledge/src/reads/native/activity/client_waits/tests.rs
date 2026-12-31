use super::super::{
    row_waits::tests::{MARIADB, Polled, has_a_transaction, poll, server},
    test_support::row_with,
};
use super::*;
use crate::innodb_transactions::gaps::EarlierPolls;
use crate::reads::session::{Rec, Value};
use culprit_model::{Error, waits::WaitMechanism};
use culprit_protocol::{CollectionStop, activity::ActivityIndex};

/// A statement that has run for so long. The poll's own rows don't say whether it computes or sends something.
fn runs(session: u64, seconds: u64) -> Rec {
    in_state(session, seconds, "executing".into())
}

fn in_state(session: u64, seconds: u64, state: Value) -> Rec {
    let elapsed = seconds * 1_000_000_000_000;
    row_with(session, "Query", true, &[("state", state), ("elapsed_ps", elapsed.into())])
}

const STATE: &str = "Sending to client";

/// A statement of a session that waits for its client. The one with the number 3 is the one that the poll saw.
fn sends(session: u64, statement: u64, rows: u64, application: Option<&str>) -> Rec {
    in_the_state(STATE, session, statement, rows, application)
}

fn in_the_state(state: &str, session: u64, statement: u64, rows: u64, application: Option<&str>) -> Rec {
    Rec::from_values(vec![
        ("id", session.into()),
        ("state", state.into()),
        ("event_id", statement.into()),
        ("rows_sent", rows.into()),
        ("application", application.map_or(Value::Null, Into::into)),
    ])
}

fn polled(version: &str, rows: Vec<Rec>, answers: Vec<Result<Vec<Rec>>>) -> Polled {
    poll(&server(version, true), &mut EarlierPolls::default(), rows, answers)
}

/// The question as the server of these tests gets it.
fn asked(version: &str, applications: bool) -> String {
    of_database(&query(Flavor::of_version(version), applications), "shop").unwrap()
}

/// How many rows the session has sent, and what its client calls itself.
fn known(polled: &Polled, session: u64) -> (Option<u64>, Option<&str>) {
    let row = &polled.rows[polled.at(session)];
    let sent = row.request_counters.as_ref().and_then(|counters| counters.rows_sent);
    (sent.map(Counter::get), row.client.as_ref().and_then(|client| client.application.as_deref()))
}

fn wait(polled: &Polled, session: u64) -> Option<&str> {
    polled.rows[polled.at(session)].wait.as_ref()?.native_type.as_deref()
}

#[test]
fn whoever_waits_for_its_client_is_named_with_the_rows_that_it_has_sent() {
    for (version, in_the_poll, state) in
        [("8.4.11", "executing".into(), STATE), (MARIADB, Value::Null, "Writing to net")]
    {
        let rows = vec![in_state(7, 60, in_the_poll), in_state(8, 60, "Sorting result".into()), has_a_transaction(9)];
        let answer = vec![in_the_state(state, 7, 3, 12_000, Some("exporter"))];
        let polled = polled(version, rows, vec![Ok(answer)]);
        assert_eq!(known(&polled, 7), (Some(12_000), Some("exporter")), "{version}");
        assert_eq!((known(&polled, 8), wait(&polled, 8)), ((None, None), None), "it works");
        let row = &polled.rows[polled.at(7)];
        // The seconds of the list of processes are those of the whole statement.
        assert_eq!((wait(&polled, 7), row.wait.as_ref().unwrap().elapsed_ms), (Some(state), None));
        assert_eq!((row.state.as_str(), row.waiting_on_lock), (state, None));
        assert_eq!(crate::wait_policy::RULES.mechanism(state), Some(WaitMechanism::ClientResultOutput));
        assert_eq!(polled.clients, Answered { waiting: 1, unread: None });
        let [(sql, bound, _)] = &polled.asked[..] else { panic!("one question") };
        assert_eq!((sql, bound.len()), (&asked(version, true), 0), "with values it would cost the server two queries");
    }
}

/// The server looks at each of its sessions for this list, so most polls do without.
#[test]
fn the_list_of_processes_is_only_read_for_a_request_that_has_run_long_enough_for_an_incident() {
    let pauses = in_state(8, 3_600, "User sleep".into());
    let waits = in_state(9, 3_600, "Waiting for table level lock".into());
    let quiet = polled("8.4.11", vec![runs(7, 49), pauses, waits, has_a_transaction(10)], vec![]);
    assert!(quiet.asked.is_empty(), "nobody can have waited for so long: {:?}", quiet.asked);
    assert_eq!(quiet.clients, Answered::default());
    let works = polled("8.4.11", vec![runs(7, 50)], vec![Ok(vec![])]);
    assert_eq!((works.asked.len(), wait(&works, 7)), (1, None));
    assert_eq!(works.clients, Answered::default());
}

/// Each of them can send rows, and only one of these numbers is there for the call.
#[test]
fn nobody_knows_what_a_call_has_sent_and_a_later_statement_is_not_the_one_of_the_poll() {
    let rows = vec![runs(7, 60), runs(8, 55), runs(9, 52), runs(10, 51)];
    let nothing = Rec::from_values(vec![
        ("id", 9u64.into()),
        ("state", STATE.into()),
        ("event_id", Value::Null),
        ("rows_sent", Value::Null),
        ("application", "exporter".into()),
    ]);
    let of_the_call = [3, 9].map(|statement| sends(7, statement, 500, Some("exporter")));
    let answer = of_the_call.into_iter().chain([sends(8, 4, 20, Some("exporter")), nothing]).collect();
    let polled = polled("8.4.11", rows, vec![Ok(answer)]);
    assert_eq!((known(&polled, 7), wait(&polled, 7)), ((None, Some("exporter")), Some(STATE)));
    for (session, does) in [(8, "it runs something else"), (9, "it runs nothing"), (10, "it isn't in the answer")] {
        assert_eq!((known(&polled, session), wait(&polled, session)), ((None, None), None), "{does}");
    }
    assert_eq!(polled.clients.waiting, 1);
}

#[test]
fn a_refused_question_costs_only_the_name_and_says_why() {
    let refused = || Error::new(ErrorCode::PermissionDenied, "SELECT command denied");
    let one = || vec![runs(7, 60)];
    let twice = polled("8.4.11", one(), vec![Err(refused()), Ok(vec![sends(7, 3, 12_000, None)])]);
    assert_eq!((known(&twice, 7), wait(&twice, 7)), ((Some(12_000), None), Some(STATE)));
    assert_eq!(twice.clients, Answered { waiting: 1, unread: Some(UnreadAnswer::because_of(&refused())) });
    let sent: Vec<_> = twice.asked.iter().map(|(sql, _, _)| sql.clone()).collect();
    assert_eq!(sent, [true, false].map(|applications| asked("8.4.11", applications)));
    // A server that is too busy isn't asked again.
    let late = CollectionStop::TimedOut.error();
    let polled = polled("8.4.11", one(), vec![Err(late.clone())]);
    assert_eq!((known(&polled, 7), wait(&polled, 7), polled.asked.len()), ((None, None), None, 1));
    assert_eq!(polled.clients, Answered { waiting: 0, unread: Some(UnreadAnswer::because_of(&late)) });
}

/// Whoever connects chooses the name. One row that a record can't hold would cost the whole poll.
#[test]
fn a_very_long_name_costs_neither_its_row_nor_the_others() {
    // The second one fits, and no longer does once `…` stands for each of its passwords.
    let with_passwords = format!("{} {}", "報".repeat(128), "-p a ".repeat(25));
    assert!(with_passwords.len() <= ClientName::MOST_BYTES);
    for long in ["報".repeat(255), with_passwords] {
        let rows = vec![runs(7, 60), runs(8, 55), has_a_transaction(9)];
        let answer = vec![sends(7, 3, 1, Some(&long)), sends(8, 3, 1, Some("exporter"))];
        let polled = polled("8.4.11", rows, vec![Ok(answer)]);
        assert_eq!(known(&polled, 8).1, Some("exporter"));
        assert!(known(&polled, 7).1.is_some_and(|name| name.ends_with('…') && !name.contains('a')));
        assert_eq!(polled.rows.len(), 3);
        ActivityIndex::validate(&polled.rows).expect("all rows of the poll can be used");
    }
}

/// Whoever has run longest comes first. The last one can be a call whose other statements didn't fit, so nobody knows whether
/// its number is the one of the call.
#[test]
fn a_full_answer_says_no_number_that_may_be_the_wrong_one() {
    let sql = query(Flavor::Mysql, true);
    assert!(sql.ends_with("ORDER BY p.TIME DESC,p.ID LIMIT 1000"), "{sql}");
    let most = u64::from(MOST_SESSIONS);
    let rows = || vec![runs(1, 60), runs(2, 55)];
    let others = |count: u64| (0..count).map(|at| sends(10_000 + at, 3, 1, None));
    let full = others(most - 2).chain([sends(1, 3, 5, None), sends(2, 3, 6, None)]).collect();
    let cut = polled("8.4.11", rows(), vec![Ok(full)]);
    assert_eq!((known(&cut, 1).0, known(&cut, 2).0, wait(&cut, 2)), (Some(5), None, Some(STATE)));
    let short = others(most - 3).chain([sends(1, 3, 5, None), sends(2, 3, 6, None)]).collect();
    assert_eq!(known(&polled("8.4.11", rows(), vec![Ok(short)]), 2).0, Some(6));
}
