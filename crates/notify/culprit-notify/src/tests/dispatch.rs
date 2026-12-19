use super::{
    AlertBatchInput, AlertCategory, AlertSeverity, AlertTransition, AvailabilityAlertInput, CustomSink,
    DeduplicationStore, DurableFileDeduplicationStore, NotificationRoute, NotificationTransport, Notifier,
    OutboundHttpRequest, OutboundHttpResponse, RecordedTransport, fake_credentials, fixture_evaluator,
    sample_availability, sample_finding, stage_routed_batch,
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

fn route(category: AlertCategory) -> NotificationRoute {
    NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: [category].into(),
        min_severity: AlertSeverity::Warning,
        send_resolutions: true,
        settings: serde_json::json!({"credential":"test"}),
    }
}

#[tokio::test]
async fn an_acknowledged_closed_trigger_cannot_mark_a_reopening_delivered() {
    let start = "2026-11-25T11:58:00Z";
    let end = "2026-11-25T12:00:00Z";
    let mut inactive = sample_finding("slow", "2026-11-25T11:59:00Z");
    inactive.inactive = true;
    let id = inactive.finding_id.clone();
    let mut state = stage_routed_batch(AlertBatchInput {
        evaluated_at: end.into(),
        assessed_finding_resources: ["res-1".into()].into(),
        findings: vec![sample_finding("slow", end), inactive, sample_finding("slow", start)],
        ..Default::default()
    });
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let credentials = fake_credentials("test", "value");
    let routes = [route(AlertCategory::HighFinding)];
    let cancel = CancellationToken::new();
    let partial = RecordedTransport::with_replies([
        Ok(OutboundHttpResponse { status: 200, body: Vec::new() }),
        Err(culprit_model::Error::internal("offline")),
    ]);
    let sent = notifier.dispatch_pending(&mut state, &routes, &credentials, &partial, &cancel).await;
    assert_eq!(sent.deliveries.len(), 1);
    assert_eq!(sent.deliveries[0].transition, AlertTransition::Triggered);
    assert_eq!(sent.failures.len(), 1);
    assert!(!state.findings["res-1"][&id].delivered);

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    let mut saved = store.load().unwrap().state;
    let retried =
        notifier.dispatch_pending(&mut saved, &routes, &credentials, &RecordedTransport::default(), &cancel).await;
    let transitions: Vec<_> = retried.deliveries.iter().map(|delivery| delivery.transition).collect();
    assert_eq!(transitions, [AlertTransition::Resolved, AlertTransition::Triggered]);
    assert!(saved.findings["res-1"][&id].delivered);
    assert!(saved.pending_deliveries.is_empty());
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
    let routes = [route(AlertCategory::EvidenceAvailability)];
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
