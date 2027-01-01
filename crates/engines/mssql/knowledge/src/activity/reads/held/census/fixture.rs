//! What a server answers a poll.
use crate::activity::reads::{held::fixture::census_row, roster::fixture::poll};
use crate::reads::{Answers, on_version};
use crate::row::{NativeRow, Val, replace};

/// A calm server, one with an open transaction and a wait for query memory, and the oldest one.
pub fn recordings() -> Vec<Answers> {
    recordings_in([1, 2])
}

pub fn recordings_of_an_instance() -> Vec<Answers> {
    recordings_in([6, 6])
}

/// `scopes` says why the poll shows a request, and why it shows a session with a transaction.
fn recordings_in([of_request, of_transaction]: [i64; 2]) -> Vec<Answers> {
    let runs = |id| replace(&census_row(id, Some(0), "running"), &[("scope_basis", Val::Int(of_request))]);
    let wait = [("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())), ("blocking_session_id", Val::Int(0))];
    let busy = vec![
        replace(&runs(42), &wait),
        in_transaction(&runs(43)),
        replace(&in_transaction(&census_row(44, None, "sleeping")), &[("scope_basis", Val::Int(of_transaction))]),
    ];
    let oldest = [vec![on_version(14)], poll(vec![runs(42)])].concat();
    vec![poll(vec![runs(42)]), poll(busy), oldest]
}

fn in_transaction(session: &NativeRow) -> NativeRow {
    let since = Val::Text("2020-01-01T07:58:30".into());
    let open = [
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(123)),
        ("transaction_start", since),
        ("transaction_opened_by_user", Val::Bool(true)),
    ];
    replace(session, &open)
}
