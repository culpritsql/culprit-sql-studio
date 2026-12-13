use super::*;
use culprit_protocol::SourcePartition;
pub async fn original_output_grants_keep_the_same_native_namespace_caller_sql_null_and_partial_facts_through_canonical_proof_replay<
    H: StoreEvidenceHarness,
>() {
    for &case in crate::capture_fixtures::output_grant::OutputGrantCase::ALL {
        let (source, records) = crate::capture_fixtures::output_grant::output_grant_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget {
                    page_rows: 1,
                    recovery_payloads: Some(RecoveryPayloadBudget::default()),
                    ..Default::default()
                },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert!(capture.is_read_complete(), "retained EOF does not upgrade native coverage: {case:?}");
        assert_eq!(capture.source(), &source);
        assert_eq!(capture.source().partition, SourcePartition::Target);
        assert!(
            culprit_core::telemetry::request_memory_acquisition_context(capture.source())
                .unwrap()
                .has_qualified_local_owner()
        );
        assert!(!serde_json::to_string(&capture).unwrap().contains("output-private-canary"));
    }
}
