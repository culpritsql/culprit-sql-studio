use super::*;
use crate::read::ReadError;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{
    MeasurementScope,
    native_counters::{CounterUnit, MeasurementValue},
};
use culprit_protocol::CollectionStop;

pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("pool_id", Val::Int(2)),
        ("name", Val::Text("Big Gateway".into())),
        ("max_count", Val::Int(1)),
        ("active_count", Val::Int(1)),
        ("waiter_count", Val::Int(2)),
        ("threshold_factor", Val::Int(8)),
        ("threshold", Val::Int(9_007_199_254_740_993)),
        ("is_active", Val::Bool(true)),
    ])
}

#[tokio::test]
async fn shared_gateway_policy_is_exact_and_never_becomes_a_database_allocation_or_a_query_owner() {
    use culprit_mssql_knowledge::request_work::compiler::CompilerGatewayFacts;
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
    assert_eq!(threshold.value, MeasurementValue::Integer("9007199254740993".into()));
    assert_eq!(second_counters.properties["threshold"], "-1");
    assert_eq!(second_counters.properties["is_active"], "0");
    assert!(!second_counters.counters.iter().any(|counter| counter.native_name == "threshold"));
    let signal = samples[0].waiting_signal().unwrap().unwrap();
    assert_eq!(signal.measurement_scope, Some(MeasurementScope::Server));
    assert_eq!(signal.status, culprit_model::resources::SignalStatus::Info);
    assert_eq!(signal.value, 2.0);
    assert!(signal.healthy_message.unwrap().render().contains("ownership"));
    assert_eq!(reader.calls.len(), 1);
    let restored = CompilerGatewayFacts::from_counters(&first_counters).unwrap();
    assert_eq!(restored.threshold_bytes, Some(9_007_199_254_740_993));
    let mut changed = first_counters;
    changed.properties.insert("threshold".into(), "9007199254740992".into());
    assert!(CompilerGatewayFacts::from_counters(&changed).is_err());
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
