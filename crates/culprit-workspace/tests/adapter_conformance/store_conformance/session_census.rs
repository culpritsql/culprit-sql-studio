use super::*;
use crate::capture_fixtures::session_census::SessionCensusCase;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

async fn collected<H: StoreEvidenceHarness>(
    case: SessionCensusCase,
) -> (Fixture, CollectionDescription, Vec<TelemetryRecord>) {
    let (source, rows) = crate::capture_fixtures::session_census::session_census_evidence(case);
    collected_original::<H>(source, rows).await
}
async fn collected_original<H: StoreEvidenceHarness>(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
) -> (Fixture, CollectionDescription, Vec<TelemetryRecord>) {
    let catalog = CatalogView::new_for::<H>();
    let recovery = culprit_native_collector::collector::analytical::test_support::collected_resource_recovery(
        H::DESTINATION,
        catalog.digest(),
        source.clone(),
        rows.clone(),
    )
    .await;
    (Fixture::from_recovery::<H>(catalog, Arc::new(recovery)).await, source, rows)
}
pub async fn collected_sealed_restarted_published_census_retains_native_session_request_relationships_and_exact_fields<
    H: StoreEvidenceHarness,
>() {
    let cases =
        SessionCensusCase::ALL.into_iter().map(crate::capture_fixtures::session_census::session_census_evidence).chain(
            crate::capture_fixtures::session_census::recent::RecentClientCase::ALL
                .into_iter()
                .map(crate::capture_fixtures::session_census::recent::recent_client_evidence),
        );
    for (source, rows) in cases {
        let (fixture, source, rows) = collected_original::<H>(source, rows).await;
        fixture.replies(if fixture.rows.is_empty() { vec![] } else { vec![fixture.rows.clone()] });
        let opened = fixture.recovery.object_reads.load(Ordering::SeqCst);
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::ActivityObservations], EvidenceReadBudget::default(), None)
            .await
            .unwrap();
        crate::capture_fixtures::activity::assert_activity_capture(&capture, &source, &rows);
        assert!(capture.is_read_complete());
        assert_eq!(capture.captured_rows(TelemetryStream::ActivityObservations), Some(rows.len() as u32));
        for (actual, native) in capture.records().iter().zip(&rows) {
            assert_eq!(actual.row(), &ExportedRecord::new(&source, capture.capture(), native.clone()).unwrap());
        }
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opened);
    }
}
pub async fn missing_session_bodies_keep_original_mars_population_and_never_requery_or_hydrate<
    H: StoreEvidenceHarness,
>() {
    let (fixture, source, _) = collected::<H>(SessionCensusCase::Mars).await;
    fixture.replies(vec![vec![]]);
    let opened = fixture.recovery.object_reads.load(Ordering::SeqCst);
    let capture = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::ActivityObservations],
            EvidenceReadBudget::default(),
            Some(fixture.recovery.as_ref()),
        )
        .await
        .unwrap();
    assert!(!capture.is_read_complete());
    assert!(capture.records().is_empty());
    assert_eq!(capture.captured_rows(TelemetryStream::ActivityObservations), Some(2));
    assert_eq!(capture.source(), &source);
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opened);
}
pub async fn altered_client_lifetimes_large_totals_nullable_fields_or_connection_id_cannot_borrow_native_receipts<
    H: StoreEvidenceHarness,
>() {
    for (case, pointer, value) in [
        (
            SessionCensusCase::IdleConnection,
            "/session_context/native/data/idle_connection/connection_id",
            json!("47dd5a75-5bb6-4487-89a7-a6b1b0d1ca12"),
        ),
        (
            SessionCensusCase::IdleConnection,
            "/session_context/native/data/idle_connection/connected_without_offset",
            json!("2019-12-31T23:00:00.0033333"),
        ),
        (SessionCensusCase::Mars, "/session_context/client_library", json!("another-library")),
        (SessionCensusCase::Mars, "/session_context/native/data/elapsed_ms", json!("600001")),
        (SessionCensusCase::Mars, "/session_context/native/data/session_database_id", json!("8")),
        (
            SessionCensusCase::Mars,
            "/session_context/native/data/session_database_name",
            json!("another-session-database"),
        ),
        (SessionCensusCase::Mars, "/session_context/native/data/request_database_id", json!("9")),
        (
            SessionCensusCase::Mars,
            "/session_context/native/data/request_connection_id",
            json!("33333333-3333-3333-3333-333333333333"),
        ),
        (
            SessionCensusCase::Mars,
            "/session_context/native/data/times/login_without_offset",
            json!("2020-01-01T11:50:01.0000000"),
        ),
        (SessionCensusCase::Mars, "/session_context/native/data/tds_protocol_version", json!(0)),
        (SessionCensusCase::Mars, "/session_counters/logical_reads", json!("9007199254740992")),
        (SessionCensusCase::Mars, "/session_context/last_request_end_age_ms", json!("3600000")),
        (SessionCensusCase::Mars, "/session_counters/cpu_ms", Value::Null),
        (SessionCensusCase::PostgresSharedLabels, "/session_context/native/data/database_oid", json!("43")),
        (
            SessionCensusCase::PostgresSharedLabels,
            "/session_context/native/data/backend_type",
            json!("parallel worker"),
        ),
        (SessionCensusCase::MysqlShared, "/session_context/native/data/default_database", json!("other")),
        (SessionCensusCase::MysqlShared, "/session_context/native/data/thread_name", json!("thread/sql/other")),
    ] {
        let (fixture, _, _) = collected::<H>(case).await;
        let column = fixture
            .catalog
            .get(TelemetryStream::ActivityObservations)
            .unwrap()
            .columns()
            .iter()
            .position(|column| column.name == "ActivityFacts")
            .unwrap();
        let mut rows = fixture.rows.clone();
        let mut detail: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        *detail.pointer_mut(pointer).unwrap() = value;
        rows[0][column] = json!(serde_json::to_string(&detail).unwrap());
        fixture.replies(vec![rows]);
        let opened = fixture.recovery.object_reads.load(Ordering::SeqCst);
        assert!(
            fixture
                .reader()
                .read_capture(
                    &fixture.range,
                    &[EvidenceFamily::ActivityObservations],
                    EvidenceReadBudget::default(),
                    Some(fixture.recovery.as_ref())
                )
                .await
                .is_err()
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opened);
    }
}
