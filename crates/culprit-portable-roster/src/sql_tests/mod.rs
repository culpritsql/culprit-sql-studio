//! Statement-level SQL lexing and inspection tests for `culprit_model::sql` and engine-portable helpers.

fn fixture_engine(roster: &culprit_model::Roster, id: &culprit_model::EngineId) -> culprit_model::Engine {
    roster.require(id).unwrap()
}

mod each_engine;
mod inspect_tests;
mod long_statement_tests;
#[cfg(feature = "native-profile")]
mod maintenance_tests;
mod predicate_tests;
mod preview_tests;
mod safety_tests;
mod tests;
