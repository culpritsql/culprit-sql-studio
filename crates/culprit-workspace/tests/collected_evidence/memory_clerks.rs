use super::fixture::Fixture;
use culprit_core::analysis::memory_clerks::MemoryClerkEvidence;
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::{
    error_detail::DeliveryProblem, identity::SharedResourceKind, runtime_measurement::MeasurementValue,
};
use culprit_protocol::{CollectionTarget, TelemetryStream};

use crate::capture_fixtures::memory_clerks::MemoryClerkCase;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{MeasurementScope, SectionCell, SectionStatus, coverage::SourceState};
use culprit_workspace::collected_resources;

#[tokio::test]
async fn authentic_clerk_captures_use_one_pure_report_and_preserve_source_counts_nodes_and_allocation_unknowns() {
    for case in MemoryClerkCase::ALL {
        let (source, records) = crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        let analysis = collected_resources::memory_clerks(&capture).unwrap();
        assert_eq!(analysis.context.source, source);
        let CollectionTarget::Shared(instance) = &source.target else { panic!("native shared clerk source") };
        assert_eq!(instance.kind, SharedResourceKind::Instance);
        assert_eq!(source.target.database(), None);
        let shown = |key: &str| analysis.report.value(key).map(SectionCell::shown);
        assert_eq!(shown("observed_from").as_deref(), Some("2020-01-01T12:00:00.000000001Z"));
        assert_eq!(shown("observed_until").as_deref(), Some("2020-01-01T12:00:00.000000009Z"));
        assert_eq!(analysis.context.records.len(), records.len());
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        let context = source.snapshot_read_context().unwrap();
        let rows = records
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!() };
                (row.source == culprit_core::source_id::MEMORY_CLERKS).then_some(row)
            })
            .collect::<Vec<_>>();
        let expected = culprit_core::analysis::memory_clerks::explain(MemoryClerkEvidence::Captured {
            context: &context,
            coverage,
            observations: &rows,
            read_complete: true,
        })
        .unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(&expected).unwrap());
        assert_eq!(analysis.report.header.sources[0].state, Some(coverage.state));
        let read = coverage.state != SourceState::Unavailable;
        assert_eq!(shown("source_rows"), read.then(|| coverage.records.to_string()));
        let entries = &analysis.report.body.entries;
        if matches!(case, MemoryClerkCase::Exact | MemoryClerkCase::SharedInstance) {
            assert_eq!(entries.len(), 2);
            assert_ne!(entries[0].values, entries[1].values);
            for entry in entries {
                assert_eq!(entry.values.len(), 11);
                assert_eq!(entry.value("pages_kb").unwrap().shown(), "9007199254740993");
                assert_eq!(entry.value("shared_memory_reserved_kb"), Some(&SectionCell::Missing));
                assert_eq!(entry.value("shared_memory_committed_kb").unwrap().shown(), "0");
            }
        }
        let measured = |entry: &culprit_model::SectionEntry| {
            let named = ["name", "memory_node_id", "clerk_count"];
            let cells = entry.values.iter().filter(|value| !named.contains(&value.key.as_str()));
            cells.map(|value| value.cell.clone()).collect::<Vec<_>>()
        };
        if case == MemoryClerkCase::Unreported {
            assert!(entries.iter().flat_map(measured).all(|cell| cell == SectionCell::Missing));
        }
        if case == MemoryClerkCase::MeasuredZero {
            let zero = SectionCell::from(culprit_model::Counter::new(0));
            assert!(entries.iter().flat_map(measured).all(|cell| cell == SectionCell::Missing || cell == zero));
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}

#[tokio::test]
async fn missing_all_clerk_bodies_remains_a_gap_with_original_native_count_and_unrelated_rows() {
    let (source, records) =
        crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(MemoryClerkCase::Exact);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis = collected_resources::memory_clerks(&capture).unwrap();
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.context.records.len(), 1);
    assert_eq!(analysis.report.value("source_rows").unwrap().shown(), "2");
    assert_eq!(analysis.report.header.observed_rows, Some(0));
    assert_eq!(analysis.report.header.status, SectionStatus::Partial);
    assert!(analysis.report.body.entries.is_empty());
    assert_eq!(fixture.recovery_object_reads(), opened);
}

#[test]
fn the_clerk_envelope_cannot_claim_a_scope_different_from_the_native_counters() {
    let (source, mut records) =
        crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(MemoryClerkCase::Exact);
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    assert_eq!(row.scope, MeasurementScope::Server);
    row.scope = MeasurementScope::Database;
    let refusal = crate::capture_fixtures::Recovery::try_capture(
        "fixture:offline-analysis",
        &culprit_model::plan::digest(b"clerk-scope-refusal"),
        source,
        records,
        100_000,
    )
    .err()
    .expect("the envelope cannot change the measured scope");
    OriginalRefusal::UnscopedSample.check(&refusal);
}

#[tokio::test]
async fn authenticated_but_malformed_native_clerk_semantics_fail_before_a_report_is_rendered() {
    for invalid_field in ["scope", "representation", "native-object", "reset"] {
        let (source, mut records) =
            crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(MemoryClerkCase::Exact);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::CounterSet(set),
            scope,
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        match invalid_field {
            "scope" => {
                // Keep the generic envelope coherent so the clerk report must reject the database claim.
                *scope = MeasurementScope::Database;
                set.scope = *scope;
                for counter in &mut set.counters {
                    counter.scope = MeasurementScope::Database;
                }
            }
            "representation" => set.counters[1].value = MeasurementValue::Real(42.0),
            "native-object" => set.counters[1].native_object = "another-native-view".into(),
            _ => set.counters[1].reset = culprit_model::time::ResetMarker::Generation("foreign-generation".into()),
        }
        assert!(set.is_valid());
        let fixture = Fixture::new(source, records).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_eq!(
            collected_resources::memory_clerks(&capture).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{invalid_field}",
        );
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}

#[tokio::test]
async fn an_operational_capture_without_clerk_coverage_is_not_a_successful_empty_clerk_report() {
    let (mut source, mut records) =
        crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(MemoryClerkCase::Exact);
    records.retain(|record| matches!(record, TelemetryRecord::Operational(row) if row.source != culprit_core::source_id::MEMORY_CLERKS));
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut source.observation else { panic!() };
    snapshot.records = records.len() as u32;
    snapshot.sources.retain(|coverage| coverage.source != culprit_core::source_id::MEMORY_CLERKS);
    let fixture = Fixture::new(source, records).await;
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let error = collected_resources::memory_clerks(&capture).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
    assert_eq!(fixture.recovery_object_reads(), opened);
}

#[tokio::test]
async fn controlled_database_clerk_captures_cannot_be_promoted_to_shared_instance_reports() {
    for case in [MemoryClerkCase::Exact, MemoryClerkCase::UnqualifiedMember] {
        let (source, records) = crate::capture_fixtures::memory_clerks::memory_clerk_evidence(case);
        assert!(source.target.database().is_some());
        let fixture = Fixture::new(source, records).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete());
        let error = collected_resources::memory_clerks(&capture).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}
