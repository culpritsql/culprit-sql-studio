//! One sealed finding is enough to exercise the warehouse cursor and lookahead.
use culprit_core::telemetry::{CollectionDescription, TelemetryRecord, fixture::ReadOnlyFixture};

pub(super) async fn retained_finding() -> ReadOnlyFixture {
    let (source, finding): (CollectionDescription, culprit_core::DerivedFinding) =
        serde_json::from_slice(include_bytes!("../../../../fixtures/retained/finding.json")).unwrap();
    let rows = vec![TelemetryRecord::DerivedFinding(Box::new(finding))];
    ReadOnlyFixture::capture_at(source, rows, 880_001, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await
}
