use super::*;
pub async fn selected_table_memory_preserves_original_owner_bounds_nulls_and_partial_or_denied_coverage<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::table_memory::TableMemoryCase::ALL {
        let (source, records) = crate::capture_fixtures::table_memory::table_memory_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}
