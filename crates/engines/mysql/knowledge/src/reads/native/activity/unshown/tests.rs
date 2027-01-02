use super::super::{
    client_waits,
    row_waits::tests::{Polled, behind, has_a_transaction, poll_without_lists, session, waits},
    test_support::{MARKED, has_rows_in_the_text, row, row_with, status, waits_in_the_text},
};
use super::*;
use crate::{
    activity::of_database,
    lock_capture::LATEST_INNODB_STATUS_SQL,
    reads::{
        session::Value,
        testing::{Read, complete},
    },
};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{ActivityBlockingStatus, CollectionStop};

/// As the other list has it: it doesn't know since when, and it has the number only of whoever waits.
fn waits_since_nobody_knows_when(session: u64) -> Rec {
    waits(session, 9_999).with_fields(&[("row_wait_ms", Value::Null)])
}

fn idle(session: u64) -> Rec {
    has_a_transaction(session).with_fields(&[("transaction_id", 0u64.into())])
}

fn runs(session: u64, sql: &str) -> Rec {
    Rec::from_values(vec![("id", session.into()), ("info", sql.into())])
}

/// Who waits for session 2, as the server answers for everybody in a queue.
fn queue() -> Result<Vec<Rec>> {
    Ok(vec![behind(401, 2, false, "opaque")])
}

fn whose_statement(polled: &Polled) -> Option<String> {
    let Some(UnreadAnswer::Refused(refusal)) = &polled.unread_transactions else { return None };
    let said = refusal.message().render();
    assert!(said.contains("Culprit asked the Performance Schema instead."), "{said}");
    Some(refusal.labels().1)
}

#[test]
fn a_poll_without_the_servers_lists_takes_the_times_and_numbers_from_its_status_text() {
    let text = status("MySQL", &[has_rows_in_the_text(2), waits_in_the_text(1, 2)]);
    let rows = vec![waits_since_nobody_knows_when(1), idle(2), row(3, "Sleep", false)];
    let polled = poll_without_lists(&mut EarlierPolls::default(), rows, vec![Ok(text), queue()]);
    let (waiter, holder) = (&polled.rows[0], &polled.rows[1]);
    assert_eq!(waiter.wait.as_ref().unwrap().elapsed_ms, Some(Counter::new(7_000)));
    assert_eq!((waiter.transaction_age_ms, waiter.key.transaction.as_deref()), (Some(Counter::new(7_000)), None));
    assert_eq!(
        (holder.transaction_age_ms, holder.key.transaction.as_deref()),
        (Some(Counter::new(90_000)), Some("402"))
    );
    assert_eq!((polled.owners(1), polled.status(1)), ([session(2)].as_slice(), ActivityBlockingStatus::Known));
    assert!(polled.rows[2].open_transactions.is_none() && polled.has_everybody);
    assert_eq!((&polled.unread_transactions, polled.unread.len()), (&None, 0), "nothing is missing");
    let asked: Vec<_> = polled.asked.iter().map(|(sql, ..)| sql.as_str()).collect();
    assert_eq!(asked[1], LATEST_INNODB_STATUS_SQL);
    assert!([asked[0], asked[2]].iter().all(|sql| sql.contains("performance_schema.events_transactions_current")));
    assert!(!format!("{:?}", polled.rows).contains(MARKED));
}

/// The text lacks whoever only reads, and a server with many transactions doesn't show all of them.
#[test]
fn a_poll_says_what_the_other_lists_lack_and_whose_statement_is_the_reason() {
    let waiter = || vec![waits_since_nobody_knows_when(1)];
    let others = |one: &str| Ok(vec![runs(71, "SELECT 'it''s whole'"), runs(75, one), runs(76, "SELECT 1")]);
    let without_a_text = || Ok(vec![]);
    for (sql, reason) in [
        ("INSERT INTO pictures VALUES (7, 'GIF", "75"),
        ("SELECT 1 /* ", "75"),
        ("INSERT INTO `pictures", "75"),
        ("SELECT 1 + ", ""),
        ("SELECT 2", ""),
    ] {
        let answers = vec![without_a_text(), others(sql), queue()];
        let polled = poll_without_lists(&mut EarlierPolls::default(), waiter(), answers);
        assert_eq!(whose_statement(&polled).as_deref(), Some(reason), "{sql}");
        assert_eq!(polled.owners(1), [session(2)], "who has the row is still known");
        assert!(polled.rows[0].wait.as_ref().unwrap().elapsed_ms.is_none());
    }
    let is_missing = |rows| {
        let text = status("MySQL", &[waits_in_the_text(1, 2)]);
        let polled =
            poll_without_lists(&mut EarlierPolls::default(), rows, vec![Ok(text), others("SELECT '"), queue()]);
        whose_statement(&polled).as_deref() == Some("75")
    };
    // Nobody could tell this transaction from the next one of the same session.
    assert!(is_missing(vec![waits_since_nobody_knows_when(1), idle(2)]));
}

#[test]
fn a_poll_asks_nothing_more_if_nobody_has_a_transaction_or_after_an_answer_that_did_not_come() {
    let polled = poll_without_lists(&mut EarlierPolls::default(), vec![row(1, "Query", true)], vec![]);
    assert_eq!((polled.asked.len(), &polled.unread_transactions), (1, &None));

    let late = || Err(CollectionStop::TimedOut.error());
    let mut earlier = EarlierPolls::default();
    let first = poll_without_lists(&mut earlier, vec![waits_since_nobody_knows_when(1)], vec![late(), queue()]);
    assert_eq!(whose_statement(&first).as_deref(), Some(""));
    // The text rests for a while then. What lacks it says so each time.
    let answers = vec![Ok(vec![runs(75, "SELECT '")]), queue()];
    let second = poll_without_lists(&mut earlier, vec![waits_since_nobody_knows_when(1)], answers);
    assert_eq!(whose_statement(&second).as_deref(), Some("75"));
    assert!(second.asked.iter().all(|(sql, ..)| sql != LATEST_INNODB_STATUS_SQL));
}

/// The other list says `executing` also of whoever waits for its client.
#[test]
fn a_poll_without_the_servers_lists_learns_from_the_command_who_waits_for_a_client() {
    let exports = || row_with(7, "Query", true, &[("elapsed_ps", 60_000_000_000_000u64.into())]);
    let in_state = |id: u64, state: &str| Rec::from_values(vec![("id", id.into()), ("state", state.into())]);
    let states = || Ok(vec![in_state(7, "Sending to client"), in_state(8, "executing")]);
    let sent = |id: u64| {
        let fields = vec![("id", id.into()), ("state", "executing".into()), ("event_id", 3u64.into())];
        Rec::from_values(fields).with_fields(&[("rows_sent", 12_000u64.into()), ("application", "exporter".into())])
    };
    let polled =
        poll_without_lists(&mut EarlierPolls::default(), vec![exports()], vec![states(), Ok(vec![sent(8), sent(7)])]);
    let wait = polled.rows[0].wait.as_ref().unwrap();
    assert_eq!((wait.native_type.as_deref(), polled.clients.waiting), (Some("Sending to client"), 1));
    let asked: Vec<_> = polled.asked[1..].iter().map(|(sql, ..)| sql.clone()).collect();
    let running = of_database(&client_waits::running_query(true), "shop").unwrap();
    assert_eq!(asked, [client_waits::STATES_SQL.to_owned(), server_lists::instead_of(&running).unwrap()]);

    let refused = || Err(Error::new(ErrorCode::PermissionDenied, "SELECT command denied"));
    let answers = vec![states(), refused(), states(), Ok(vec![sent(7)])];
    let polled = poll_without_lists(&mut EarlierPolls::default(), vec![exports()], answers);
    assert_eq!((polled.clients.waiting, polled.clients.unread), (1, None), "only the application is missing");
    let nobody =
        poll_without_lists(&mut EarlierPolls::default(), vec![exports()], vec![Ok(vec![in_state(7, "executing")])]);
    assert_eq!((nobody.clients.waiting, nobody.asked.len()), (0, 2));
}

#[test]
fn the_live_view_says_what_the_other_lists_lack() {
    let listed = |state: Value| {
        let fields = vec![("id", 1u64.into()), ("trx_state", state), ("trx_ms", 9_999u64.into())];
        vec![Rec::from_values(fields).with_fields(&[("row_wait_ms", Value::Null)])]
    };
    let look = |rows: &mut Vec<Rec>, answers| {
        let mut reader = Read::with(answers);
        let lacks = complete(complete_the_live_view(&mut reader, rows)).unwrap();
        (lacks, reader.queries.len())
    };
    assert_eq!(look(&mut listed(Value::Null), vec![]), (None, 0));

    let mut rows = listed(LOCK_WAIT.into());
    let text = || Ok(status("MySQL", &[waits_in_the_text(1, 2)]));
    assert_eq!(look(&mut rows, vec![text()]), (None, 1));
    assert_eq!(
        (rows[0].unsigned("trx_ms").unwrap(), rows[0].unsigned("row_wait_ms").unwrap()),
        (Some(7_000), Some(7_000))
    );

    let mut rows = listed(LOCK_WAIT.into());
    let (lacks, asked) = look(&mut rows, vec![Ok(vec![]), Ok(vec![runs(75, "SELECT '")])]);
    assert_eq!((lacks.unwrap().labels().1, asked), ("75".to_owned(), 2));
    assert_eq!(rows[0].unsigned("trx_ms").unwrap(), Some(9_999), "the other list has the age");

    let mut rows = listed("RUNNING".into());
    assert_eq!(look(&mut rows, vec![Ok(vec![])]), (None, 1), "it waits for nobody");
}
