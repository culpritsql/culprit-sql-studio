//! One sealed finding is enough to exercise the warehouse cursor and lookahead.
use culprit_core::telemetry::{CollectionDescription, NativeRange, ObservationReferences, TelemetryRecord};
use culprit_protocol::ReferenceCoverage;

pub(super) struct FleetRange;

impl culprit_evidence::analytical::test_support::retained::FixtureBinding for FleetRange {
    type Domain = NativeRange;

    fn owner(id: &culprit_model::EngineId) -> culprit_model::ResolvedEngine {
        culprit_portable_roster::builtin_roster().require(id).unwrap()
    }

    fn references(source: &CollectionDescription, records: &[TelemetryRecord]) -> ReferenceCoverage {
        records.iter().collect::<ObservationReferences>().coverage(true, Some(source))
    }
}

pub(super) type ReadOnlyFixture = culprit_evidence::analytical::test_support::read_only::ReadOnlyFixture<FleetRange>;

pub(super) async fn retained_finding() -> ReadOnlyFixture {
    let (source, finding): (CollectionDescription, culprit_core::DerivedFinding) =
        serde_json::from_slice(include_bytes!("../../../../fixtures/retained/finding.json")).unwrap();
    let rows = vec![TelemetryRecord::DerivedFinding(Box::new(finding))];
    ReadOnlyFixture::capture_at(source, rows, 880_001, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await
}
