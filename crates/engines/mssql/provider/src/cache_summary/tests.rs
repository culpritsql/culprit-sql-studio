use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{
    MeasurementScope, ResetMarker,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample},
};

pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("visible_plans", Val::Int(5)),
        ("total_plans", Val::Int(3)),
        ("known_sizes", Val::Int(3)),
        ("total_bytes", Val::Int(9_007_199_254_740_993)),
        ("adhoc_lookup_one_entries", Val::Int(1)),
        ("prepared_lookup_one_entries", Val::Int(2)),
        ("adhoc_lookup_one_bytes", Val::Int(1024)),
        ("prepared_lookup_one_bytes", Val::Int(9_007_199_254_739_969)),
    ])
}
#[tokio::test]
async fn cache_entry_counts_and_bytes_keep_precision_scope_and_the_same_app_projection() {
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let summary = read(&mut reader).await.unwrap();
    assert_eq!(summary.application().total_plans, 3.0);
    assert_eq!(summary.application().single_use_bytes, 1024.0);
    assert_eq!(summary.application().single_use_plans, 1.0);
    assert_eq!(summary.prepared_lookup_one_bytes, 9_007_199_254_739_969);
    let facts = summary.counters();
    assert_eq!(facts.len(), 6);
    assert!(facts.iter().all(NativeCounterSample::is_valid));
    let bytes = &facts[1];
    assert_eq!(bytes.value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(bytes.unit, CounterUnit::Bytes);
    assert_eq!(bytes.scope, MeasurementScope::Database);
    assert_eq!(bytes.nature, CounterNature::Gauge);
    assert_eq!(bytes.reset, ResetMarker::Unknown);
}
#[tokio::test]
async fn only_a_confirmed_empty_cache_turns_native_sum_nulls_into_zero() {
    let empty = Rec::of(&[
        ("visible_plans", Val::Int(0)),
        ("total_plans", Val::Int(0)),
        ("known_sizes", Val::Int(0)),
        ("total_bytes", Val::Null),
        ("adhoc_lookup_one_entries", Val::Null),
        ("prepared_lookup_one_entries", Val::Null),
        ("adhoc_lookup_one_bytes", Val::Null),
        ("prepared_lookup_one_bytes", Val::Null),
    ]);
    let other_databases_only = replace(
        &empty,
        &[
            ("visible_plans", Val::Int(12)),
            ("adhoc_lookup_one_entries", Val::Int(0)),
            ("prepared_lookup_one_entries", Val::Int(0)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![empty]), Ok(vec![other_databases_only])]);
    let summary = read(&mut reader).await.unwrap();
    assert_eq!(summary.application(), PlanCacheUse::default());
    assert_eq!(summary.counters().len(), 6);
    assert_eq!(read(&mut reader).await.unwrap().application(), PlanCacheUse::default());
    for invalid in [
        replace(&row(), &[("known_sizes", Val::Int(2))]),
        replace(&row(), &[("total_bytes", Val::Null)]),
        replace(&row(), &[("adhoc_lookup_one_bytes", Val::Int(-1))]),
        replace(&row(), &[("adhoc_lookup_one_entries", Val::Int(4))]),
        replace(&row(), &[("prepared_lookup_one_bytes", Val::Null)]),
        replace(&row(), &[("prepared_lookup_one_entries", Val::Int(3))]),
        replace(&row(), &[("prepared_lookup_one_bytes", Val::Int(9_007_199_254_740_993))]),
    ] {
        assert!(read(&mut FakeRead::new(vec![Ok(vec![invalid])])).await.is_err());
    }
}
#[tokio::test]
async fn over_budget_cache_never_publishes_a_partial_database_total() {
    let limit = culprit_mssql_knowledge::plan_cache::reads::summary::MAX_VISIBLE_PLANS;
    let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[("visible_plans", Val::Int(limit + 1))])])]);
    let error = read(&mut reader).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    let sql = &reader.calls[0].sql;
    assert!(sql.find(&format!("TOP ({})", limit + 1)).unwrap() < sql.find("dm_exec_plan_attributes").unwrap());
}

#[tokio::test]
async fn failed_or_missing_cache_aggregates_are_unavailable_without_an_empty_fallback_or_retry() {
    for result in [Ok(vec![]), Ok(vec![row(), row()]), Err(ReadError::Stopped(CollectionStop::TimedOut))] {
        let mut reader = FakeRead::new(vec![result]);
        assert!(read(&mut reader).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}
