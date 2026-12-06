//! Synthetic native history rows for the decoder and authenticated writer fixtures.
#[cfg(feature = "native-test-support")]
use super::super::{DatabaseScope, ResourceHistorySelection, ResourceReader};
use crate::{
    read::ReadResult,
    resources::test_support::{inventory_row, replace, row},
    value::{Rec, Val},
};
#[cfg(feature = "native-test-support")]
use culprit_mssql_knowledge::resources::history::{ResourceHistoryHeader, ResourceHistorySample};
#[cfg(feature = "native-test-support")]
use culprit_read::NativeHistoryCapture;

pub(super) const LOGICAL: &str = "11111111-1111-1111-1111-111111111111";
pub(super) const PHYSICAL: &str = "22222222-2222-2222-2222-222222222222";
pub(super) const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";
pub(super) fn governance() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(LOGICAL.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ])
}
pub(super) fn authority(at: &str) -> Rec {
    replace(
        &crate::activity::database_context::fixture::row(5),
        &[
            ("incarnation", Val::Text(LOGICAL.into())),
            ("physical_incarnation", Val::Text(PHYSICAL.into())),
            ("updateability", Val::Text("READ_ONLY".into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}
pub(super) fn inventory(role: i64) -> Rec {
    replace(&inventory_row(), &[("replica_role", Val::Int(role))])
}
pub(super) fn sample(at: &str, role: i64) -> Rec {
    replace(
        &row(at),
        &[
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Text(REPLICA.into())),
            ("replica_role", Val::Int(role)),
        ],
    )
}
pub(super) fn replies(role: i64) -> Vec<ReadResult<Vec<Rec>>> {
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

#[cfg(feature = "native-test-support")]
pub fn readonly_history_fixture(
    selection: ResourceHistorySelection,
) -> impl NativeHistoryCapture<
    Header = ResourceHistoryHeader,
    Row = ResourceHistorySample,
    Completion = bool,
    Work = crate::SourceReadMetrics,
> {
    let reader = crate::resources::test_support::FakeRead::new(replies(1)).with_generation(1);
    ResourceReader::new(reader, selection, DatabaseScope { host: "fixture.invalid".into(), port: 1433 })
}
