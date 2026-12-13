//! Statement-level SQL lexing and inspection tests for `culprit_model::sql` and engine-portable helpers.

mod inspect_tests;
#[path = "maintenance/tests.rs"]
mod maintenance_tests;
mod predicate_tests;
mod preview_tests;
mod safety_tests;
mod scoped_parity;
mod tests;
