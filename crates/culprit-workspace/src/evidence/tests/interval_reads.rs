//! The reader's half of the shared cases. The warehouse views prove the same answers in `adapter_conformance`.
use super::lifecycle::fixture::Fixture;
use super::*;
use crate::capture_fixtures::{
    interval_reads::{INCARNATION, IntervalCase, Verdict, cases, unidentified},
    window::{case, window},
};
use culprit_protocol::{
    CollectedWindowGap, DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, IncidentDatabaseSelector, PublishedResourceRequest,
    PublishedResourceSelector, TelemetryStream, WarehouseWindowQuery, WarehouseWindowView,
};

#[tokio::test]
async fn the_reader_counts_the_same_read_of_an_interval_as_the_warehouse_views() {
    let (source, records) = case(6, Some(INCARNATION));
    let fixture = Fixture::capture(source, records).await;
    let (first, token) = (PublishedResourceRequest::default(), CancellationToken::new());
    let resources = fixture.service.resources(&first, EvidenceReadBudget::default(), &token).await.unwrap();
    let namespace = &resources.resources[0].selector.namespace_id;
    for case in cases().into_iter().chain([unidentified()]) {
        assert_eq!(read(&fixture, namespace, &case).await, case.verdict, "{}", case.name);
    }
}

async fn read(fixture: &Fixture, namespace: &str, case: &IntervalCase) -> Verdict {
    for read in &case.reads {
        let range = fixture.append_read(read.source.clone(), read.records.clone(), read.capture.clone()).await;
        if read.loses_a_row {
            fixture.omit_row(&range, TelemetryStream::QueryRuntime, 0);
        }
        if !read.published {
            fixture.unpublish(&range);
        }
    }
    let route = case.reads[0].source.target.database().unwrap();
    let database = IncidentDatabaseSelector::from_route(route).unwrap();
    let request = WarehouseWindowQuery {
        resource: PublishedResourceSelector { namespace_id: namespace.into(), database },
        window: window(case.hour, case.hour + 1),
        as_of: "2030-01-01T00:00:00Z".into(),
        view: WarehouseWindowView::QueryHistory,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    let budget = EvidenceReadBudget::default();
    let report = fixture.service.window(&request, budget, &CancellationToken::new()).await.unwrap();
    if report.originals.is_empty() {
        return Verdict::NotPublished;
    }
    let analysis = report.workload.analysis().unwrap();
    let has = |kind: fn(&CollectedWindowGap) -> bool| analysis.gaps.iter().any(kind);
    if has(|gap| matches!(gap, CollectedWindowGap::UnqualifiedScope { .. })) {
        assert!(analysis.superseded.is_empty(), "no read replaces another one");
        return Verdict::DatabaseNotIdentified;
    }
    if has(|gap| matches!(gap, CollectedWindowGap::AmbiguousRevision { .. })) {
        return Verdict::Ambiguous;
    }
    if has(|gap| matches!(gap, CollectedWindowGap::IncompleteOriginal { .. })) {
        return Verdict::RowsMissing;
    }
    let [section] = analysis.sections.as_slice() else { panic!("{}: one read counts", case.name) };
    Verdict::Counts(section.analysis.runtime_totals.as_ref().unwrap().executions.parse().unwrap())
}
