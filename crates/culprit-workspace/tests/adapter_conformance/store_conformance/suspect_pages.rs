use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

use super::*;
use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_evidence::original_projection::{OriginalProjection, VerifiedOriginal};
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
pub async fn original_retained_history_counts_and_unavailable_states_survive_the_physical_codec<
    H: StoreEvidenceHarness,
>() {
    for_each_verified_suspect_page_history::<H>(|_, original| {
        let read = CapturedRows::<culprit_core::Observation>::reconstruct(original).unwrap();
        assert!(read.read_complete);
        assert_eq!(read.captured_references().unwrap().len(), original.records().len());
    })
    .await;
}

/// A composition-root test can attach the declared read's meaning after this physical custody proof.
pub async fn for_each_verified_suspect_page_history<H: StoreEvidenceHarness>(
    mut verify: impl FnMut(SuspectPageHistoryCase, &VerifiedOriginal<'_, culprit_core::telemetry::NativeRange>),
) {
    for case in SuspectPageHistoryCase::ALL {
        let (source, rows) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
        let fixture = Fixture::new::<H>(source, rows).await;
        let object_reads = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.reply_families(FAMILY, 1);
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget { page_rows: 1, ..budget() }, None)
            .await
            .unwrap();
        verify(case, &crate::capture_fixtures::suspect_pages::verify_readback(case, &capture, &fixture.range));
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), object_reads);
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}
pub async fn changed_retained_count_or_current_native_id_cannot_reuse_an_original_receipt<H: StoreEvidenceHarness>() {
    for (pointer, value) in [
        ("/sample/row/retained_rows", json!("5")),
        ("/sample/row/native_database_id", json!(8)),
        ("/sample/observed_at", json!("2020-01-01T12:00:00.600000000Z")),
    ] {
        let (source, rows) =
            crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(SuspectPageHistoryCase::Active);
        let fixture = Fixture::new::<H>(source, rows).await;
        let object_reads = fixture.recovery.object_reads.load(Ordering::SeqCst);
        let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
        let mut rows = fixture.rows.clone();
        let mut details: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        let field = details.pointer_mut(pointer).expect("current native history field");
        assert_ne!(*field, value, "{pointer}");
        *field = value;
        rows[0][column] = json!(serde_json::to_string(&details).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget { page_rows: 1, ..budget() }, None)
            .await
            .unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{pointer}"
        );
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), object_reads, "{pointer}");
    }
}
