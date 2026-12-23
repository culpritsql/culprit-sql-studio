use super::fixture::section;
use super::*;
use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
use crate::capture_fixtures::suspect_pages::assert_suspect_page_history_capture;
use crate::capture_fixtures::suspect_pages::suspect_page_history_evidence;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::TelemetryStream;
#[tokio::test]
async fn retained_history_uses_original_proof_and_one_canonical_explanation_without_recovery() {
    for case in SuspectPageHistoryCase::ALL {
        let (source, rows) = suspect_page_history_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture =
            fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
        assert_suspect_page_history_capture(&capture, &source, &rows);
        let analysis = section(&capture, LabelledSection::SuspectPages).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(fixture.recovery_object_reads(), opened);
        let section = serde_json::to_value(&*analysis.report).unwrap();
        case.assert_public_section(&section, capture.is_read_complete());
        assert_eq!(section["header"]["provenance"]["engine"], serde_json::json!(source.target.engine()));
        assert!(section["header"]["provenance"].get("scan_id").is_none());
    }
}
#[tokio::test]
async fn absent_original_body_retains_a_gap_and_never_recovers_or_reports_zero() {
    let (source, rows) = suspect_page_history_evidence(SuspectPageHistoryCase::Active);
    let fixture = Fixture::new(source, rows).await;
    let opened = fixture.recovery_object_reads();
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture =
        fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
    let analysis = section(&capture, LabelledSection::SuspectPages).unwrap();
    SuspectPageHistoryCase::Active.assert_public_section(&serde_json::to_value(&*analysis.report).unwrap(), false);
    assert_eq!(fixture.recovery_object_reads(), opened);
}
