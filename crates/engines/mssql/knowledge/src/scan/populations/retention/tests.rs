//! Native workload-retention budget tests. Composed population-snapshot retention runs in
//! `culprit-workspace::registry::mssql::scan::populations`.
use super::*;
use culprit_protocol::CollectionStop;

#[test]
fn retained_workloads_share_one_budget_and_bounded_serialization_stops_without_building_an_output_buffer() {
    let workload = crate::scan::tests::workload_with(Some(culprit_model::WorkloadKind::IntervalHistory));
    let statements: std::collections::HashMap<String, crate::query_store::reads::statement::CompilationStatement> =
        Default::default();
    let bytes = serialized_size(&(&workload, &statements), MAX_RETAINED_WORKLOAD_BYTES).unwrap();
    let mut budget = WorkloadBudget { remaining: bytes, exhausted: false };
    budget.retain(&workload, &Default::default()).unwrap();
    let error = budget.retain(&workload, &Default::default()).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
    assert!(budget.exhausted());
    assert_eq!(
        CollectionStop::from_error(&serialized_size(&(&workload, &statements), bytes - 1).unwrap_err()),
        CollectionStop::ByteLimit
    );
}
