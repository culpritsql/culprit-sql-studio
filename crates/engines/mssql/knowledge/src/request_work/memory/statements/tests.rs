use super::*;
use crate::activity::MssqlActivityPoint;
use crate::request_work::{memory::ExecutionGrantState, mssql_request_statement_identity};
use crate::row::hex;
use crate::test_support::request_memory::{associated, observation};

type Grant = ExecutionGrantObservation<MssqlActivityPoint>;

/// A request that runs the statement which begins at this byte of the batch.
fn grant(session: &str, state: ExecutionGrantState, start: u32, kibibytes: u64) -> Grant {
    let mut grant = observation::<MssqlActivityPoint>(session, state);
    associated(&mut grant);
    let request = grant.request.as_mut().unwrap();
    request.statement_identity = mssql_request_statement_identity(&"02".repeat(32), start, -1, 7);
    grant.native_properties.insert("plan_handle".into(), hex(&[1; 32]).into());
    let amount = Some(Counter::new(kibibytes));
    (grant.granted_kibibytes, grant.requested_kibibytes) = match state {
        ExecutionGrantState::Granted => (amount, amount),
        ExecutionGrantState::Waiting => (None, amount),
    };
    grant
}

fn held(session: &str, start: u32, kibibytes: u64) -> Grant {
    grant(session, ExecutionGrantState::Granted, start, kibibytes)
}

fn waits(session: &str, start: u32, kibibytes: u64) -> Grant {
    grant(session, ExecutionGrantState::Waiting, start, kibibytes)
}

/// Where each statement begins, how much its requests hold, and how much others of them wait for.
fn found(subject: &Grant, grants: &[Grant]) -> Vec<(u32, u64, u64)> {
    let share = |statement: &NamedStatement| {
        let StatementShare::QueryMemory { holding, waiting } = &statement.had else { panic!() };
        (statement.locator.statement_start_bytes, holding.kibibytes.get(), waiting.kibibytes.get())
    };
    named(subject, grants.iter()).iter().map(share).collect()
}

#[test]
fn the_waiting_statement_comes_first_and_then_whoever_took_most_of_the_memory() {
    let all = [waits("60", 0, 64), held("56", 40, 300), held("57", 80, 500), waits("61", 0, 32), waits("62", 120, 900)];
    let expected = [(0, 0, 96), (80, 500, 0), (40, 300, 0), (120, 0, 900)];
    assert_eq!(found(&all[0], &all), expected);
    let reversed: Vec<_> = all.iter().rev().cloned().collect();
    assert_eq!(found(&all[0], &reversed), expected, "the order of the rows decides nothing");
}

#[test]
fn a_statement_says_which_of_its_requests_has_the_most() {
    let all = [waits("60", 0, 64), held("56", 40, 300), held("57", 40, 500), waits("61", 40, 32)];
    let named = named(&all[0], all.iter());
    let StatementShare::QueryMemory { holding, waiting } = &named[1].had else { panic!() };
    let session = |requests: &MemoryRequests| requests.largest.as_ref().map(|key| key.session.id.clone()).unwrap();
    assert_eq!((holding.requests, holding.kibibytes.get(), session(holding)), (2, 800, "57".into()));
    assert_eq!((waiting.requests, waiting.kibibytes.get(), session(waiting)), (1, 32, "61".into()));
}

#[test]
fn only_the_largest_are_asked_for() {
    let mut all: Vec<_> = (1..=8).map(|at| held(&format!("{}", 50 + at), at * 40, u64::from(at) * 100)).collect();
    all.push(waits("70", 0, 64));
    let starts: Vec<_> = found(all.last().unwrap(), &all).into_iter().map(|(start, ..)| start).collect();
    assert_eq!(starts, [0, 320, 280, 240, 200]);
    assert_eq!(starts.len(), MAX_SELECTED_STATEMENTS);
}

/// The session can have begun something else between the two reads. Then the plan of the grant isn't the one of its request.
#[test]
fn a_request_that_has_moved_on_names_no_statement() {
    let waiter = waits("60", 0, 64);
    let mut other = held("56", 40, 300);
    other.request_association = RequestGrantAssociation::ChangedRequest;
    let unknown = observation::<MssqlActivityPoint>("57", ExecutionGrantState::Granted);
    let mut without_plan = held("58", 80, 300);
    without_plan.native_properties.clear();
    assert_eq!(found(&waiter, &[waiter.clone(), other, unknown, without_plan]), [(0, 0, 64)]);
}
