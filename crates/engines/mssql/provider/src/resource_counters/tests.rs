use super::*;
use culprit_model::{MeasurementScope, SourceState};
use culprit_mssql_knowledge::scan::areas::resource_counters::fixture::{state, successful};

#[tokio::test]
async fn opt_in_spec_explicitly_requested_facts_are_staged_through_confirmed_close_without_creating_pressure_verdicts()
{
    let mut reader = successful();
    let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
    let counters = counters.unwrap();
    assert_eq!(counters.len(), 2);
    assert!(counters.iter().all(|sample| sample.scope == MeasurementScope::Server && sample.is_valid()));
    assert!(counters.iter().all(|sample| !sample.properties.contains_key("query_id")));
    assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::Collected);
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Collected);
    assert_eq!(reader.closed, 1);
    assert_eq!(reader.calls.len(), 3);
    assert_eq!(reader.calls[0].limit, MAX_ROWS_PER_SOURCE + 1);
    assert_eq!(reader.calls[2].limit, MAX_ROWS_PER_SOURCE + 1);
    let budget = crate::execution::resource_counter_budget();
    budget.validate().unwrap();
    assert_eq!(budget.max_queries, 4);
    assert_eq!(budget.max_snapshot_rows, MAX_ROWS_PER_SOURCE as u32);
    assert_eq!(budget.statement_timeout_ms, 3_000);
    assert_eq!(budget.total_timeout_ms, 10_000);
}
