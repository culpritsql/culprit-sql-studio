use super::*;
use crate::{resources::test_support::replace, value::Val};

use culprit_mssql_knowledge::plan_cache::reads::cached_runtime::fixture::summary_row;
#[tokio::test]
async fn unknown_native_counters_cannot_become_zero_cost_workload_or_trigger_detail_reads() {
    let row = replace(&summary_row(), &[("unqualified_entries", Val::Int(1)), ("executions", Val::Null)]);
    assert!(Summary::decode(&row).unwrap().counts.is_none());
    let mut reader = crate::resources::test_support::FakeRead::new(vec![Ok(vec![row])]);
    let result = crate::workload::from_plan_cache(
        &mut reader,
        &culprit_model::snapshot_options::SnapshotOptions::default(),
        true,
    )
    .await
    .unwrap();
    assert!(result.workload.queries.is_empty());
    assert_eq!(reader.calls.len(), 1);
    assert!(result.coverage.outcomes().iter().any(|source| source.source == crate::sources::PLAN_CACHE.name
        && source.state == culprit_model::SourceState::Partial));
}
