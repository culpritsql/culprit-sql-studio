use super::*;
use culprit_protocol::TelemetryStream;
pub async fn mi_interval_projection_preserves_original_scope_wide_values_and_partial_or_unavailable_coverage<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase::ALL {
        let (source, records) =
            crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opened = fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst);
        fixture.reply_families(&[EvidenceFamily::ResourceSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::ResourceSamples],
                EvidenceReadBudget { page_rows: 1, ..Default::default() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().recovery_objects, 0);
        assert_eq!(fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst), opened);
        assert_eq!(capture.source(), &source);
        assert_eq!(capture.captured_rows(TelemetryStream::ResourceSamples), Some(records.len() as u32));
        if let Some(row) = capture.records().first() {
            let TelemetryRecord::ResourceSample(record) = &row.row().record else {
                panic!("expected a resource sample");
            };
            assert_eq!(record.replica_id(), None);
            let culprit_core::telemetry::ResourceSampleRecord::ManagedInstance(native) = record else {
                panic!("expected the original managed-instance interval");
            };
            assert_eq!(record.at(), native.ended_at);
            assert_eq!(native.io_bytes_read.as_deref(), Some("9223372036854775807"));
        }
    }
}
