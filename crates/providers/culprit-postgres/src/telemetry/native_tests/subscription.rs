//! The original counters and their reset must survive the normal producer and signed row identity.
use super::owned_fixture::{Captured, capture, specification};
use super::*;

#[tokio::test]
#[ignore = "requires dev/smoke-providers.py postgres-subscription-errors"]
async fn native_subscription_apply_failure() {
    let budget = CollectionBudget::default();
    let connection = specification("culprit_smoke", budget.clone()).await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Snapshot { dataset: SnapshotDataset::Operational },
        budget,
    };
    let captured = capture(&connection, request.clone(), &CollectionCancellation::default()).await;
    let set = subscription(&captured);
    assert!(set.identity.qualifiers.contains_key("subid"));
    assert!(set.properties.contains_key("counter_observed_at"));
    assert!(set.properties.contains_key("counter_member"));
    assert_eq!(set.properties["in_recovery"], "false");
    let count = |name| {
        let counter = set.counters.iter().find(|counter| counter.key == name).unwrap();
        assert!(matches!(counter.reset, culprit_core::ResetMarker::At(_)));
        counter.value.integer().unwrap()
    };
    assert!(count("apply_error_count") >= 1);
    assert_eq!(count("confl_insert_exists"), count("apply_error_count"));
    assert_eq!(count("sync_error_count"), 0);
    let restricted = ConnectionSpec {
        user: Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap()),
        password: Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap()),
        ..connection
    };
    let restricted_capture = capture(&restricted, request, &CollectionCancellation::default()).await;
    let restricted_set = subscription(&restricted_capture);
    assert_eq!(restricted_set.counters, set.counters);
    assert!(!restricted_set.properties.contains_key("counter_member"));
}

fn subscription(captured: &Captured) -> &NativeCounterSet {
    captured
        .records
        .iter()
        .find_map(|row| {
            let TelemetryRecord::Operational(point) = &row.record else { return None };
            let OperationalFact::CounterSet(set) = &point.fact else { return None };
            (point.source == "pg_stat_subscription_stats"
                && set.properties.get("subname").map(String::as_str) == Some("orders_sub"))
            .then_some(set)
        })
        .unwrap()
}
