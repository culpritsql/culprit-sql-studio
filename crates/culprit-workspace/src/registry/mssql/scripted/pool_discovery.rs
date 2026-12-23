use super::*;
use crate::registry::mssql::recipes::tests::in_any_order;
use culprit_core::telemetry::NativeDataset;
use culprit_model::error::{ErrorCode, Result};
use culprit_model::identity::SharedResourceKind;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionBudget;

async fn discover(membership: std::result::Result<Vec<NativeRow>, ScriptError>) -> Result<Vec<CollectionResource>> {
    let edition = NativeRow::of(&[("edition", Val::Int(5))]);
    let (driver, trace) = scripted::provider("original.invalid", 1433, Some(1), vec![Ok(vec![edition]), membership])?;
    let request = ResourceDiscoveryRequest { kind: SharedResourceKind::Pool, budget: CollectionBudget::default() };
    let discovered = MssqlBinding(driver).telemetry_resources(&request).await;
    let calls = trace.calls();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|call| call.limit <= 2));
    assert_eq!(trace.close_count(), 1);
    discovered
}

#[tokio::test]
async fn discovery_is_bounded_metadata_and_does_not_turn_a_nonpooled_database_into_a_resource() {
    let row = scripted::pool_member();
    let resources = discover(Ok(vec![row.clone()])).await.unwrap();
    let [pool] = resources.as_slice() else { panic!("one native pool membership") };
    assert_eq!(
        in_any_order(pool.collections.clone()),
        in_any_order(vec![
            TelemetryCollection::ResourceHistory,
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))),
            TelemetryCollection::Snapshot(SnapshotDataset::Settings),
        ])
    );
    let unpooled = replace(&row, &[("pool_name", Val::Null)]);
    assert!(discover(Ok(vec![unpooled])).await.unwrap().is_empty());
    let denied = scripted::refusal(ErrorCode::PermissionDenied, 300);
    assert_eq!(discover(Err(denied)).await.unwrap_err().code, ErrorCode::PermissionDenied);
}
