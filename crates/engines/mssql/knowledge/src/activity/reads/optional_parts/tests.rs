//! A part that the server refused stays out for an hour, and nothing but a refusal takes one out.
use super::*;
use crate::activity::reads::{IdentityDetail, page_server_reads::Availability};
use crate::session::scripted::refusal;
use culprit_protocol::CollectionStop;
use std::time::Duration;

fn poll() -> String {
    let fields =
        sql::RequestFields { page_server_reads: Availability::NotApplicable, statement_names: true, memory_hint: true };
    sql::metadata(IdentityDetail::Endpoint, fields)
}

fn refused(part: OptionalPart) -> Error {
    match part {
        OptionalPart::MemoryHint => refusal(ErrorCode::QueryFailed, 10715),
        OptionalPart::Transactions => refusal(ErrorCode::PermissionDenied, 300),
    }
    .into_error()
}

fn without(parts: &[OptionalPart]) -> String {
    parts.iter().fold(poll(), |sql, part| part.taken_out_of(&sql))
}

/// Sends one poll or follow-up to a server that refuses these parts. Returns every statement that it got.
fn sent(known: &RefusedParts, asker: Asker, now: Instant, refuses: &[OptionalPart], sees_others: bool) -> Vec<String> {
    let full = poll();
    let mut attempt = Attempt::new(&full, known, asker, now);
    let mut sent = vec![attempt.statement()];
    while let Some(part) = refuses.iter().find(|part| part.is_in(sent.last().unwrap())) {
        assert!(attempt.leaves_out_what(&refused(*part)));
        sent.push(attempt.statement());
    }
    let lacks_transactions = !OptionalPart::Transactions.is_in(sent.last().unwrap());
    assert_eq!(attempt.answered(sees_others).is_some(), lacks_transactions);
    sent
}

#[test]
fn the_statement_of_a_poll_has_both_parts_and_is_shorter_without_them() {
    for part in OptionalPart::ALL {
        assert!(part.is_in(&poll()), "{part:?}");
        let smaller = without(&[part]);
        assert!(!part.is_in(&smaller), "{part:?}");
        assert!(smaller.contains("sys.dm_exec_sessions"), "{part:?} takes nobody away");
    }
    let smaller = without(&[OptionalPart::Transactions]);
    assert!(!smaller.contains("sys.dm_tran_"), "one view that is left would be refused again");
    for column in ["transaction_id", "transaction_start", "is_user_transaction", "database_id", "log_bytes"] {
        assert!(sql::NO_TRANSACTIONS.contains(&format!(" AS {column}")), "{column} is still selected");
    }
}

#[test]
fn only_a_refusal_leads_to_another_statement() {
    let full = poll();
    let stops = [
        CollectionStop::TimedOut,
        CollectionStop::Pressure,
        CollectionStop::PressureUnavailable,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::SourceUnavailable,
    ];
    let of_another_kind = refusal(ErrorCode::QueryFailed, 8623).into_error();
    for error in stops.into_iter().map(CollectionStop::error).chain([of_another_kind]) {
        let known = RefusedParts::default();
        let mut attempt = Attempt::new(&full, &known, Asker::Poll, Instant::now());
        assert!(!attempt.leaves_out_what(&error), "{error:?}");
        assert_eq!(attempt.statement(), full);
        assert!(known.known().refused.is_empty());
    }
}

#[test]
fn a_part_is_left_out_once_and_the_second_refusal_is_the_answer() {
    let (full, known) = (poll(), RefusedParts::default());
    let mut attempt = Attempt::new(&full, &known, Asker::Poll, Instant::now());
    for part in OptionalPart::ALL {
        assert!(attempt.leaves_out_what(&refused(part)));
        assert!(!attempt.leaves_out_what(&refused(part)), "{part:?} isn't in the statement any more");
    }
}

#[test]
fn a_refusal_costs_nothing_more_for_an_hour_and_is_tried_again_after_it() {
    use OptionalPart::{MemoryHint, Transactions};
    let cases: [(&[OptionalPart], Vec<String>); 4] = [
        (&[], vec![poll()]),
        (&[MemoryHint], vec![poll(), without(&[MemoryHint])]),
        (&[Transactions], vec![poll(), without(&[Transactions])]),
        (&[MemoryHint, Transactions], vec![poll(), without(&[MemoryHint]), without(&[MemoryHint, Transactions])]),
    ];
    for (refuses, expected) in cases {
        let (known, start) = (RefusedParts::default(), Instant::now());
        let ask = |asker, after| sent(&known, asker, start + after, refuses, true);
        assert_eq!(ask(Asker::Poll, Duration::ZERO), expected);
        let last = std::slice::from_ref(expected.last().unwrap());
        for minute in [1, 30, 59] {
            assert_eq!(ask(Asker::Poll, Duration::from_secs(60 * minute)), last, "{refuses:?} after {minute} minutes");
        }
        // A follow-up has no room for a second try, so it waits for the next poll to find out.
        assert_eq!(ask(Asker::FollowUp, ASKED_AGAIN_AFTER), last, "{refuses:?}");
        assert_eq!(ask(Asker::Poll, ASKED_AGAIN_AFTER), expected, "{refuses:?}");
        assert_eq!(ask(Asker::Poll, ASKED_AGAIN_AFTER + Duration::from_secs(60)), last, "{refuses:?}");
    }
}

/// Of all rights, this one is noticed at once: the login sees the others now, and saw only itself before.
#[test]
fn a_right_that_was_granted_brings_the_transactions_back_in_the_poll_after_the_next() {
    let refuses = [OptionalPart::Transactions];
    let (known, now) = (RefusedParts::default(), Instant::now());
    let ask = |refuses: &[OptionalPart], sees_others| sent(&known, Asker::Poll, now, refuses, sees_others);
    assert_eq!(ask(&refuses, false).len(), 2);
    assert_eq!(ask(&refuses, false), [without(&refuses)]);
    assert_eq!(ask(&[], true), [without(&refuses)], "the first poll that sees the others");
    assert_eq!(ask(&[], true), [poll()]);
}

/// Without any right at all, the smaller statement is refused too.
#[test]
fn a_server_that_showed_nothing_is_asked_for_everything_once_it_answers() {
    let full = poll();
    let (known, now) = (RefusedParts::default(), Instant::now());
    let mut attempt = Attempt::new(&full, &known, Asker::Poll, now);
    let error = refused(OptionalPart::Transactions);
    assert!(attempt.leaves_out_what(&error));
    assert!(!attempt.leaves_out_what(&error));
    assert_eq!(sent(&known, Asker::Poll, now, &[], true), [without(&[OptionalPart::Transactions])]);
    assert_eq!(sent(&known, Asker::Poll, now, &[], true), [full]);
}

#[test]
fn a_statement_without_transactions_changes_nothing_about_them() {
    let (known, now) = (RefusedParts::default(), Instant::now());
    sent(&known, Asker::Poll, now, &[OptionalPart::Transactions], true);
    let page = format!("SELECT 1 FROM sys.dm_exec_requests {}", crate::activity::MEMORY_HINT);
    let attempt = Attempt::new(&page, &known, Asker::FollowUp, now);
    assert_eq!(attempt.statement(), page);
    assert_eq!(attempt.answered(true), None);
    assert_eq!(sent(&known, Asker::Poll, now, &[], true), [without(&[OptionalPart::Transactions])]);
}
