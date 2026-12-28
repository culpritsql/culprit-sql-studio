//! A published database and fixed cutoff select original incidents, independently of workload pages.
use super::*;
use crate::{IncidentTime, WarehouseIncidentReader};
use culprit_protocol::PublishedResourceWindow;

fn observed() -> PublishedResourceWindow {
    PublishedResourceWindow { from: "2020-01-01T12:00:00Z".into(), until: "2020-01-01T12:00:02Z".into() }
}

#[tokio::test]
async fn discovery_keeps_exact_bounds_and_cutoff_through_episode_completion() {
    let scenario = scenario().await;
    let resource = scenario.selector().await;
    let window = observed();
    let store = &scenario.fixture.store;
    let prior_reads = store.row_requests.lock().unwrap().len();
    let report = WarehouseIncidentReader::incident(
        &scenario.fixture.service,
        &resource,
        IncidentTime::Window { window: &window, as_of: ANALYZED_AT },
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(report.discovery_complete, "{:?}", report.gaps);
    assert_eq!(report.from, window.from);
    assert_eq!(report.until, window.until);
    assert_eq!(report.recorded_before, ANALYZED_AT);
    assert_eq!(revisions(&report), BTreeSet::from([1, 2]));
    assert!(report.relationships.iter().any(|link| link.reference.as_ref() == Some(&scenario.original)
        && link.availability == IncidentEvidenceAvailability::Authenticated));
    let requests = store.candidate_requests.lock().unwrap();
    let [first, follow] = requests.as_slice() else { panic!("expected discovery and one episode") };
    assert_eq!(
        first.selection,
        IncidentCandidateSelection::Around { database: resource.database, from: window.from, until: window.until }
    );
    assert!(matches!(follow.selection, IncidentCandidateSelection::Episode { .. }));
    assert!(requests.iter().all(|request| request.recorded_before == ANALYZED_AT));
    let reads = store.row_requests.lock().unwrap();
    assert!(!reads[prior_reads..].iter().any(|(stream, _, _)| matches!(
        stream,
        TelemetryStream::QueryRuntime
            | TelemetryStream::QueryWaits
            | TelemetryStream::QueryDefinitions
            | TelemetryStream::PlanDefinitions
    )));
}

#[tokio::test]
async fn a_publication_in_the_window_can_report_an_earlier_observation() {
    let scenario = scenario().await;
    let window = PublishedResourceWindow { from: ANALYZED_AT.into(), until: "2020-01-01T12:01:01Z".into() };
    let report = WarehouseIncidentReader::incident(
        &scenario.fixture.service,
        &scenario.selector().await,
        IncidentTime::Window { window: &window, as_of: ANALYZED_AT },
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(report.discovery_complete, "{:?}", report.gaps);
    assert_eq!(revisions(&report), BTreeSet::from([1, 2]));
}

#[tokio::test]
async fn a_candidate_after_the_cutoff_is_rejected_before_fetching_its_originals() {
    let scenario = scenario().await;
    let resource = scenario.selector().await;
    let store = &scenario.fixture.store;
    let rows = store.row_requests.lock().unwrap().len();
    // The test store deliberately returns the later publication anyway.
    let cutoff = "2020-01-01T12:00:59Z";
    let result = WarehouseIncidentReader::incident(
        &scenario.fixture.service,
        &resource,
        IncidentTime::Window { window: &observed(), as_of: cutoff },
        &CancellationToken::new(),
    )
    .await;
    assert!(result.is_err());
    let requests = store.candidate_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].recorded_before, cutoff);
    assert_eq!(store.row_requests.lock().unwrap().len(), rows);
}

#[tokio::test]
async fn namespace_mismatch_or_cancelled_recovery_cannot_reach_discovery() {
    let scenario = scenario().await;
    let resource = scenario.selector().await;
    let mut foreign = resource.clone();
    foreign.namespace_id = digest(b"other recovery namespace");
    let window = observed();
    let time = IncidentTime::Window { window: &window, as_of: ANALYZED_AT };
    let cancellation = CancellationToken::new();
    let fixture = &scenario.fixture;
    let error = WarehouseIncidentReader::incident(&fixture.service, &foreign, time, &cancellation).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
    fixture.objects.stall.store(true, Ordering::SeqCst);
    let read = WarehouseIncidentReader::incident(&fixture.service, &resource, time, &cancellation);
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => panic!("unexpected completed namespace read: {result:?}"),
        _ = async {
            while fixture.objects.active.load(Ordering::SeqCst) == 0 { tokio::task::yield_now().await; }
        } => (),
    }
    cancellation.cancel();
    assert_eq!(CollectionStop::from_error(&read.await.unwrap_err()), CollectionStop::Cancelled);
    assert_eq!(fixture.objects.active.load(Ordering::SeqCst), 0);
    assert!(fixture.store.candidate_requests.lock().unwrap().is_empty());
}
