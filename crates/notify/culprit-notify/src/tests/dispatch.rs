use super::{
    AlertBatchInput, AlertCategory, AlertSeverity, AvailabilityAlertInput, CustomSink, NotificationRoute,
    NotificationTransport, Notifier, OutboundHttpRequest, OutboundHttpResponse, RecordedTransport, fake_credentials,
    fixture_evaluator, sample_availability,
};
use async_trait::async_trait;
use culprit_model::Result;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct PausedAfterFirst(AtomicUsize);

#[async_trait]
impl NotificationTransport for PausedAfterFirst {
    async fn send_http(&self, _: OutboundHttpRequest<'_>, _: &CancellationToken) -> Result<OutboundHttpResponse> {
        match self.0.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(OutboundHttpResponse { status: 200, body: Vec::new() }),
            1 => std::future::pending().await,
            _ => panic!("a paused route cannot start its third delivery"),
        }
    }
}

#[tokio::test]
async fn dropping_dispatch_commits_only_acknowledgements_and_preserves_retry_order() {
    let stamp = "2026-11-25T12:00:00Z";
    let batch = AlertBatchInput {
        evaluated_at: stamp.into(),
        availability: ["one", "two", "three"]
            .into_iter()
            .map(|name| AvailabilityAlertInput { resource_id: name.into(), ..sample_availability(stamp) })
            .collect(),
        ..Default::default()
    };
    let routes = [NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: [AlertCategory::EvidenceAvailability].into(),
        min_severity: AlertSeverity::Warning,
        send_resolutions: true,
        settings: serde_json::json!({"credential":"test"}),
    }];
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let credentials = fake_credentials("test", "value");
    let cancel = CancellationToken::new();
    let (_, mut state) = fixture_evaluator()
        .evaluate_for_routes(batch.validate_history_keys().unwrap(), Default::default(), &notifier, &routes)
        .unwrap();
    let intended = state.pending_deliveries.clone();
    assert_eq!(intended.len(), 3);
    let stalled = PausedAfterFirst::default();
    {
        let work = notifier.dispatch_pending(&mut state, &routes, &credentials, &stalled, &cancel);
        tokio::pin!(work);
        tokio::select! {
            biased;
            _ = &mut work => panic!("the second delivery has no acknowledgement"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(stalled.0.load(Ordering::SeqCst), 2);
    }
    assert_eq!(state.pending_deliveries, intended[1..]);
    assert!(state.availability["one"].delivered);
    assert!(!state.availability["two"].delivered);
    assert!(!state.availability["three"].delivered);
    state.validate_for_save().unwrap();

    let retried =
        notifier.dispatch_pending(&mut state, &routes, &credentials, &RecordedTransport::default(), &cancel).await;
    assert!(retried.failures.is_empty());
    let keys: Vec<_> = retried.deliveries.iter().map(|item| &item.dedup_key).collect();
    assert_eq!(keys, [&intended[1].event.dedup_key, &intended[2].event.dedup_key]);
    assert!(state.pending_deliveries.is_empty());
    assert!(state.availability.values().all(|record| record.delivered));
}
