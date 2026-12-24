//! Driver fixtures exercising the declared native workload reads.
#[cfg(test)]
use culprit_model::snapshot_options::SnapshotOptions;
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::WorkloadResult;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::{waits_grant, waits_not_captured};

#[cfg(test)]
pub(crate) async fn from_plan_cache(
    client: &mut impl crate::read::NativeRead,
    options: &SnapshotOptions,
    current_types: bool,
) -> culprit_model::Result<WorkloadResult> {
    culprit_mssql_knowledge::query_store::reads::workload::from_plan_cache(
        client,
        options,
        current_types,
        &crate::read::ReadSession::application_budget(),
    )
    .await
}
#[cfg(test)]
#[path = "workload/native_tests.rs"]
mod native_tests;
#[cfg(test)]
#[path = "workload/variant_native_tests.rs"]
mod variant_native_tests;
