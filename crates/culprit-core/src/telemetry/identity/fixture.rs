//! Test-only wire fixtures use the same source, normalization and identity as the native encoder.
use crate::telemetry::{CollectionDescription, NativeRange, ObservationReferences, TelemetryRecord};
use culprit_protocol::ReferenceCoverage;

pub struct NativeCases;

impl culprit_evidence::analytical::test_support::retained::FixtureBinding for NativeCases {
    type Domain = NativeRange;

    fn owner(id: &culprit_model::EngineId) -> culprit_model::ResolvedEngine {
        culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap().require(id).unwrap()
    }

    fn historical_record(
        source: &CollectionDescription,
        capture: &culprit_model::CaptureIdentity,
        record: TelemetryRecord,
    ) -> culprit_model::Result<super::ExportedRecord> {
        // A mixed capture can contain legitimate siblings. Preserve their current encoding unchanged.
        let refusal = match super::ExportedRecord::new(source, capture, record.clone()) {
            Ok(valid) => return Ok(valid),
            Err(error) => error,
        };
        assert_eq!(
            refusal.diagnostic().and_then(|diagnostic| diagnostic.locator()),
            Some("telemetry.export.owner_matches_capture"),
            "only a foreign-owner refusal can be reproduced by this fixture",
        );
        TelemetryRecord::encode(source, capture, record, TelemetryRecord::original_profile(source)?)
    }

    fn references(source: &CollectionDescription, records: &[TelemetryRecord]) -> ReferenceCoverage {
        records.iter().collect::<ObservationReferences>().coverage(true, Some(source))
    }
}

pub type ReadOnlyFixture = culprit_evidence::analytical::test_support::read_only::ReadOnlyFixture<NativeCases>;
pub type Recovery = culprit_evidence::analytical::test_support::retained::Recovery<NativeCases>;
