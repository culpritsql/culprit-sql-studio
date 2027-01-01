//! Synthetic native history rows for the decoder and authenticated writer fixtures.
use crate::read::ReadResult;
use crate::value::{Rec, Val};
pub(super) use culprit_mssql_knowledge::resources::reads::history::fixture::readable_member::*;

pub(in crate::telemetry::resources) fn replies(role: i64) -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![governance()]),
        Ok(vec![authority("2020-01-01T06:02:00Z")]),
        Ok(vec![inventory(role)]),
        Ok(vec![authority("2020-01-01T06:02:01Z")]),
        Ok(vec![sample("2020-01-01T06:00:15Z", role), sample("2020-01-01T06:00:30Z", role)]),
        Ok(vec![authority("2020-01-01T06:02:02Z")]),
        Ok(vec![authority("2020-01-01T06:02:03Z")]),
        Ok(vec![inventory(role)]),
    ]
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn readonly_history_fixture() -> culprit_model::Result<crate::MssqlProvider> {
    let reader = crate::resources::test_support::FakeRead::new(replies(1)).with_generation(1);
    crate::read::scripted::with_reader("fixture.invalid", 1433, reader)
}
