use super::fixture::{Fixture, section};
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::hyperscale_log_components::hyperscale_log_component_evidence_cases;
use culprit_core::analysis::labelled::explain_recorded;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::original_projection::state::reports::SnapshotEvidence;
use culprit_model::SectionStatus;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::TelemetryStream;
const FAMILIES: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
#[tokio::test]
async fn all_native_component_cases_use_the_same_view_and_preserve_exact_original_scope_and_clocks() {
    for (source, records) in hyperscale_log_component_evidence_cases() {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILIES).await;
        assert_operational_capture(&capture, &source, &records);
        let analysis = section(&capture, LabelledSection::HyperscaleLogComponents).unwrap();
        let recorded = records.iter().map(|record| record.operational().unwrap()).collect::<Vec<_>>();
        let expected = explain_recorded(
            LabelledSection::HyperscaleLogComponents,
            SnapshotEvidence { source: &source, observations: &recorded, read_complete: true },
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(fixture.recovery_object_reads(), opened);
        let read = analysis.report.header.status != SectionStatus::Unavailable;
        let rows = read.then(|| culprit_model::Counter::new(records.len() as u64).into());
        assert_eq!(analysis.report.value("source_rows"), rows.as_ref());
        assert_eq!(analysis.report.value("observed_from").unwrap().shown(), "2026-11-18T12:00:00.000000001Z");
    }
}
#[tokio::test]
async fn missing_body_keeps_original_component_count_and_never_becomes_a_complete_or_healthy_empty_point() {
    let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILIES).await;
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis = section(&capture, LabelledSection::HyperscaleLogComponents).unwrap();
    assert_eq!(analysis.report.value("source_rows"), Some(&culprit_model::Counter::new(2).into()));
    assert_eq!(analysis.report.header.observed_rows, Some(1));
    assert_eq!(analysis.report.header.status, SectionStatus::Partial);
}
