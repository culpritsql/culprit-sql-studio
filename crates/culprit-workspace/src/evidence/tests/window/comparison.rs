//! Two windows of one archive go through the real reader before their queries are judged.
use super::*;
use crate::capture_fixtures::window::{case, scale_duration, window};
use culprit_model::changes::ChangeStatus;
use culprit_protocol::{CollectedComparisonGap, WarehouseWindowComparison, WarehouseWindowComparisonQuery};

async fn compare(fixture: &Fixture, request: &WarehouseWindowQuery) -> WarehouseWindowComparison {
    let query = WarehouseWindowComparisonQuery {
        resource: request.resource.clone(),
        baseline: window(6, 7),
        recent: window(7, 8),
        as_of: request.as_of.clone(),
    };
    let mut reports = Vec::new();
    for window in &query.windows() {
        let cancellation = CancellationToken::new();
        reports.push(fixture.service.window(window, EvidenceReadBudget::default(), &cancellation).await.unwrap());
    }
    compare_archived_windows(query, &reports[0], &reports[1], fixture.service.roster()).unwrap()
}

#[tokio::test]
async fn a_statement_keeps_its_identity_from_one_window_read_to_the_next() {
    let (fixture, request) = fixture().await;
    let (source, mut rows) = case(7, Some("window-original-epoch"));
    scale_duration(&mut rows, 2.0);
    fixture.append_capture(source, rows, 100_001).await;

    let comparison = compare(&fixture, &request).await;
    let [population] = comparison.populations.as_slice() else { panic!("one execution population") };
    assert_eq!(population.engine, engine_ids::POSTGRES);
    let [query] = population.queries.as_ref().unwrap().as_slice() else { panic!("one statement") };
    assert_eq!((query.status, query.ratio), (ChangeStatus::Regressed, Some(2.0)));
    assert!(population.gaps.is_empty());
    assert!(comparison.qualifications.is_empty(), "{:?}", comparison.qualifications);
}

/// A database restored under the same name starts another history. Its first hour isn't compared with the last one's.
#[tokio::test]
async fn windows_of_two_native_epochs_say_why_nothing_was_compared() {
    let (fixture, request) = fixture().await;
    let (source, mut rows) = case(7, Some("another-window-epoch"));
    scale_duration(&mut rows, 2.0);
    fixture.append_capture(source, rows, 100_001).await;

    let comparison = compare(&fixture, &request).await;
    assert_eq!(comparison.populations.len(), 2);
    assert!(comparison.populations.iter().all(|population| population.queries.is_none()));
    let missing = CollectedComparisonGap::PopulationMissingFromWindow.explanation();
    assert_eq!(comparison.qualifications.iter().filter(|told| **told == missing).count(), 1);
}
