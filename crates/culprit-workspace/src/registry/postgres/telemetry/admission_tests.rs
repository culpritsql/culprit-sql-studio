use super::*;
use culprit_core::TelemetryProvider;
use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[test]
fn task_space_is_explicitly_unsupported_without_connecting_or_starting_a_runtime() {
    let provider = crate::registry::postgres::PostgresBinding::new(&ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
        host: "fixture.invalid".into(),
        port: Some(9),
        database: Some("fixture".into()),
        user: Some("monitor".into()),
        ..Default::default()
    })
    .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::TaskSpace,
        ))),
        budget: CollectionBudget::default(),
    };
    assert_eq!(
        provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).err().unwrap().code,
        culprit_model::error::ErrorCode::Unsupported
    );
}
