use super::*;
use culprit_core::{ConnectionSpec, TelemetryProvider, telemetry::MssqlDataset};

#[test]
fn task_space_is_explicitly_unsupported_without_connecting_or_starting_a_runtime() {
    let provider = crate::registry::postgres::PostgresBinding::new(&ConnectionSpec {
        engine: Some(culprit_core::engine_ids::POSTGRES),
        host: "fixture.invalid".into(),
        port: Some(9),
        database: Some("fixture".into()),
        user: Some("monitor".into()),
        ..Default::default()
    })
    .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace)),
        budget: CollectionBudget::default(),
    };
    assert_eq!(
        provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).err().unwrap().code,
        culprit_core::ErrorCode::Unsupported
    );
}
