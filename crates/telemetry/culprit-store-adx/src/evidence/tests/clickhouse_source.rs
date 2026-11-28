use super::*;

#[tokio::test]
async fn clickhouse_query_and_view_incidents_and_the_redacted_family_survive_publication() {
    let (source, rows) = test_support::clickhouse_incident_capture();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
    let capture = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { page_rows: 1, ..Default::default() },
            None,
        )
        .await
        .unwrap();
    test_support::assert_operational_capture(&capture, &source, &rows);
    assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
}
