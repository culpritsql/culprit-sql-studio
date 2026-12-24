use super::*;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::t;
use culprit_protocol::{
    EvidenceGap, IncidentReadGap, TelemetryStream, WarehouseWindowGap, WarehouseWindowView, WindowNativeClock,
};

#[tokio::test]
async fn missing_native_input_is_an_explicit_unplaced_partial_published_answer_without_current_or_neighbor_substitution()
 {
    let (fixture, mut request) = fixture().await;
    publish_current_findings(&fixture, 100_100, PublishedCase::Genuine).await;
    fixture.objects.remove_range_index(&fixture.request.range_id);
    request.view = WarehouseWindowView::PublishedAnswers;
    let before = fixture.objects.snapshot();
    let row_start = fixture.store.row_requests.lock().unwrap().len();
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    assert!(matches!(report.workload, WindowWorkload::NotRequested));
    assert_eq!(report.published.len(), 1);
    let published = &report.published[0];
    assert!(
        !published.findings.is_empty(),
        "the actual sealed interpretation remains available with its unavailable lineage"
    );
    assert!(!published.read_complete);
    assert!(!published.native_window_qualified);
    assert!(matches!(published.native_clock, WindowNativeClock::Unknown));
    assert!(report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::UnavailableAnalysisInputs { .. })));
    assert!(report.incidents.gaps.iter().any(|gap| matches!(gap, IncidentReadGap::CaptureUnavailable { gaps, .. }
        if gaps.iter().any(|gap| gap.reason == EvidenceGapReason::OriginalNotCommitted))));
    assert!(
        fixture.store.row_requests.lock().unwrap()[row_start..].iter().all(|(stream, _, _)| matches!(
            stream,
            TelemetryStream::DerivedIncidents | TelemetryStream::DerivedFindings | TelemetryStream::DerivedChanges
        )),
        "missing native data cannot be recovered by opening neighboring raw rows"
    );
    assert_eq!(fixture.objects.snapshot(), before);
}

#[tokio::test]
async fn an_answer_whose_originals_wait_for_their_publication_is_not_visible_yet_instead_of_unavailable() {
    let (fixture, mut request) = fixture().await;
    publish_current_findings(&fixture, 100_100, PublishedCase::Genuine).await;
    fixture.store.publication.lock().unwrap().take();
    request.view = WarehouseWindowView::PublishedAnswers;
    let mut report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    culprit_core::prepare_window_report_for_reader(&mut report);
    let [published] = &report.published[..] else { panic!("one answer: {}", report.published.len()) };
    assert!(!published.read_complete);
    let waits = "Some collected data is not visible in the warehouse yet. Refresh later to see it.".to_owned();
    assert!(published.limitations.contains(&waits), "{:?}", published.limitations);
    assert_eq!(report.qualifications.iter().filter(|text| **text == waits).count(), 1);
    let known = report.incidents.gaps.iter().all(|gap| match gap {
        IncidentReadGap::CaptureUnavailable { gaps, .. } | IncidentReadGap::OriginalUnavailable { gaps, .. } => {
            EvidenceGap::not_visible_yet(gaps)
        }
        _ => true,
    });
    assert!(known, "each gap keeps the reason: {:?}", report.incidents.gaps);
    let wrong = [t!("window.reader.unavailable_inputs"), t!("window.reader.incomplete")];
    let said = report.qualifications.iter().chain(&published.limitations);
    assert!(said.clone().all(|text| !wrong.contains(text)), "{:?}", said.collect::<Vec<_>>());
}
