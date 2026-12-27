use super::{fixture::row, *};
use crate::{
    row::{Val, replace},
    session::scripted::FakeRead,
};
use culprit_model::{
    MeasurementScope,
    native_counters::{CounterUnit, MeasurementValue},
};

#[tokio::test]
async fn shared_gateway_policy_is_exact_and_never_becomes_a_database_allocation_or_a_query_owner() {
    use crate::request_work::compiler::CompilerGatewayFacts;
    let bypassed =
        replace(&row(), &[("pool_id", Val::Int(3)), ("threshold", Val::Int(-1)), ("is_active", Val::Bool(false))]);
    let mut reader = FakeRead::new(vec![Ok(vec![row(), bypassed])]);
    let samples = read(&mut reader, 10).await.unwrap();
    let (first_key, first_counters) = samples[0].sample().unwrap().into_parts();
    let (second_key, second_counters) = samples[1].sample().unwrap().into_parts();
    assert!(first_counters.is_valid() && second_counters.is_valid());
    assert_ne!(first_key, second_key, "different native pools cannot share observation identity");
    assert_eq!(first_counters.scope, MeasurementScope::Server);
    assert_eq!(first_counters.identity.qualifiers["resource_pool_id"], "2");
    assert_eq!(first_counters.properties["threshold_factor"], "8");
    let threshold = first_counters.counters.iter().find(|counter| counter.native_name == "threshold").unwrap();
    assert_eq!(threshold.unit, CounterUnit::Bytes);
    assert_eq!(threshold.value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(second_counters.properties["threshold"], "-1");
    assert_eq!(second_counters.properties["is_active"], "0");
    assert!(!second_counters.counters.iter().any(|counter| counter.native_name == "threshold"));
    let signal = samples[0].waiting_signal().unwrap().unwrap();
    assert_eq!(signal.measurement_scope, Some(MeasurementScope::Server));
    assert_eq!(signal.status, culprit_model::resources::SignalStatus::Info);
    assert_eq!(signal.value, 2.0);
    assert!(signal.healthy.unwrap().contains("ownership"));
    assert_eq!(reader.calls.len(), 1);
    let restored = CompilerGatewayFacts::from_counters(&first_counters).unwrap();
    assert_eq!(restored.threshold_bytes, Some(9_007_199_254_740_993));
    let mut changed = first_counters;
    changed.properties.insert("threshold".into(), "9007199254740992".into());
    assert!(CompilerGatewayFacts::from_counters(&changed).is_err());
}

#[tokio::test]
async fn gateways_are_ordered_here_and_not_on_a_server_that_lacks_memory() {
    let gateway = |pool, name: &str| replace(&row(), &[("pool_id", Val::Int(pool)), ("name", Val::Text(name.into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![gateway(10, "a"), gateway(2, "b"), gateway(2, "a")])]);
    let samples = read(&mut reader, 10).await.unwrap();
    let order = samples.iter().map(|sample| sample.counters().identity);
    let order: Vec<_> = order.map(|id| (id.qualifiers["resource_pool_id"].clone(), id.id)).collect();
    assert_eq!(order, [("2".into(), "a".into()), ("2".into(), "b".into()), ("10".into(), "a".to_owned())]);
    assert!(!reader.calls[0].sql.contains("ORDER BY"));
}

#[tokio::test]
async fn truncated_duplicate_invalid_and_failed_gateway_reads_never_publish_partial_or_healthy_counts() {
    for reply in [
        Ok(vec![row(), row()]),
        Ok(vec![replace(&row(), &[("threshold", Val::Int(-2))])]),
        Ok(vec![replace(&row(), &[("active_count", Val::Null)])]),
        Ok(vec![replace(&row(), &[("waiter_count", Val::Int(-1))])]),
        Ok(vec![replace(&row(), &[("is_active", Val::Int(2))])]),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ] {
        let mut reader = FakeRead::new(vec![reply]);
        assert!(read(&mut reader, 10).await.is_err());
        assert_eq!(reader.calls.len(), 1, "there is no retry or unbounded fallback");
    }
    let other = replace(&row(), &[("pool_id", Val::Int(3))]);
    let mut reader = FakeRead::new(vec![Ok(vec![row(), other])]);
    assert!(read(&mut reader, 1).await.is_err());
    assert_eq!(reader.calls[0].limit, 2, "read one overflow witness, not an unbounded result");
}

#[tokio::test]
async fn idle_gateways_remain_exportable_without_adding_health_rows_and_counts_do_not_change_identity() {
    let changed = replace(&row(), &[("active_count", Val::Int(0)), ("waiter_count", Val::Int(0))]);
    let mut reader = FakeRead::new(vec![Ok(vec![row()]), Ok(vec![changed])]);
    let first = read(&mut reader, 10).await.unwrap().remove(0);
    let second = read(&mut reader, 10).await.unwrap().remove(0);
    let (first_key, _) = first.sample().unwrap().into_parts();
    let (second_key, second_counters) = second.sample().unwrap().into_parts();
    assert_eq!(first_key, second_key);
    assert!(second.waiting_signal().unwrap().is_none());
    assert!(second_counters.is_valid());
}
