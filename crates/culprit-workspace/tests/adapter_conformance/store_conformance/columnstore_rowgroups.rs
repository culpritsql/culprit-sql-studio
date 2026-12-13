use super::*;
pub async fn selected_columnstore_rowgroups_replay_original_scopes_limits_nulls_and_exact_native_bytes<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::columnstore_rowgroups::ColumnstoreRowgroupCase::ALL {
        let (source, records) = crate::capture_fixtures::columnstore_rowgroups::columnstore_rowgroup_evidence(case);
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
