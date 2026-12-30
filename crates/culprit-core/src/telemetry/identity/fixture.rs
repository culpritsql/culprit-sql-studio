//! Test-only wire fixtures use the same source, normalization and identity as the native encoder.
use crate::telemetry::{CollectionDescription, NativeRange, ObservationReferences, TelemetryRecord};
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_protocol::ReferenceCoverage;

pub mod cases;
#[cfg(feature = "test-support")]
pub mod recorded;
#[cfg(feature = "test-support")]
#[path = "../../../../../tests/support/capture_fixtures/scope_selection.rs"]
pub mod scope_selection;

pub fn fixture_roster() -> &'static culprit_model::Roster {
    static ROSTER: std::sync::OnceLock<culprit_model::Roster> = std::sync::OnceLock::new();
    ROSTER.get_or_init(culprit_portable_roster::builtin_roster)
}

pub fn fixture_engine(id: impl std::borrow::Borrow<culprit_model::EngineId>) -> culprit_model::Engine {
    fixture_roster().require(id.borrow()).unwrap()
}

pub struct NativeCases;

impl culprit_evidence::analytical::test_support::retained::FixtureBinding for NativeCases {
    type Domain = NativeRange;

    fn owner(id: &culprit_model::EngineId) -> culprit_model::Engine {
        culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap().require(id).unwrap()
    }

    fn historical_record(
        source: &CollectionDescription,
        capture: &culprit_model::CaptureIdentity,
        mut record: TelemetryRecord,
        expected: OriginalRefusal,
    ) -> culprit_model::Result<super::ExportedRecord> {
        // A mixed capture can contain legitimate siblings. Preserve their current encoding unchanged.
        let refusal = match super::ExportedRecord::new(source, capture, record.clone()) {
            Ok(valid) => return Ok(valid),
            Err(error) => error,
        };
        expected.check(&refusal);
        let profile = TelemetryRecord::original_profile(source)?;
        if expected.row_rule().is_none() {
            return TelemetryRecord::encode(source, capture, record, profile);
        }
        let refusal =
            record.normalize_for_source(source, profile).expect_err("the normalized sample must still fail admission");
        expected.check_row(&refusal);
        assert_eq!(record.is_valid(), !matches!(expected, OriginalRefusal::ForeignSource));
        TelemetryRecord::encode_normalized(source, capture, record)
    }

    fn references(source: &CollectionDescription, records: &[TelemetryRecord]) -> ReferenceCoverage {
        records.iter().collect::<ObservationReferences>().coverage(true, Some(source))
    }
}

pub type ReadOnlyFixture = culprit_evidence::analytical::test_support::read_only::ReadOnlyFixture<NativeCases>;
pub type Recovery = culprit_evidence::analytical::test_support::retained::Recovery<NativeCases>;
