//! Driver fixtures exercising the declared native workload reads.
use culprit_model::snapshot_options::SnapshotOptions;
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::WorkloadResult;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::{waits_grant, waits_not_captured};
use culprit_mssql_knowledge::scan_workload::Workload;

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
pub(crate) fn demo_workload() -> Workload {
    // The saved demo names wait categories for display. Native acquisition carries their typed classes.
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot["workload"].take();
    for query in workload["queries"].as_array_mut().unwrap() {
        for wait in query["waits"].as_array_mut().unwrap() {
            let category =
                culprit_model::waits::WaitClass::from_recorded_category(wait["category"].as_str().unwrap()).unwrap();
            wait["category"] = serde_json::to_value(category).unwrap();
        }
    }
    serde_json::from_value(workload).unwrap()
}

#[cfg(test)]
#[path = "workload/native_tests.rs"]
mod native_tests;
#[cfg(test)]
#[path = "workload/variant_native_tests.rs"]
mod variant_native_tests;
