//! What Query Store says about the queries that it saw compiled.
use crate::activity::reads::{
    held::{compiler_admission, fixture::census_row},
    roster::fixture::poll,
};
use crate::query_store::reads::fixture::compilation_row;
use crate::reads::Answers;
use crate::row::{NativeRow, Val};

/// An export, a request that waits to compile, and a server where nobody does. There the question is about a failed run.
pub fn recordings() -> Vec<Answers> {
    let and_queries = |mut answers: Answers| {
        answers.extend::<Answers>(vec![
            (&["FROM sys.query_store_query q"], vec![compilation_row()]),
            (&["o.actual_state_desc"], vec![NativeRow::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]),
        ]);
        answers
    };
    let waits = compiler_admission::fixture::recordings().swap_remove(0);
    [vec![], waits, poll(vec![census_row(42, Some(0), "running")])].map(and_queries).into()
}
