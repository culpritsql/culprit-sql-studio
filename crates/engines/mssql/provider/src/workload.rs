//! Open the driver-owned plan-cache read with the same bounds as its native session.
use crate::read::NativeRead;
#[cfg(test)]
use culprit_model::Coverage;
use culprit_model::snapshot_options::SnapshotOptions;
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::{
    WorkloadResult, finish_query_store, read_query_store,
};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::workload::{
    verify_runtime_window, waits_grant, waits_not_captured,
};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mssql_knowledge::scan_workload::Workload;

pub(crate) async fn from_plan_cache(
    client: &mut impl NativeRead,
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
#[cfg(any(test, feature = "native-test-support"))]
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
#[path = "workload/identity_tests.rs"]
mod identity_tests;
#[cfg(test)]
#[path = "workload/native_tests.rs"]
mod native_tests;
#[cfg(test)]
#[path = "workload/parameter_tests.rs"]
mod parameter_tests;
#[cfg(test)]
#[path = "workload/replica_tests.rs"]
mod replica_tests;
#[cfg(test)]
#[path = "workload/variant_native_tests.rs"]
mod variant_native_tests;
#[cfg(test)]
#[path = "workload/window_tests.rs"]
mod window_tests;

/// Workload from Query Store over the scan's window. Query Store keeps runtime stats per interval (often an
/// hour), so the window reaches back to the start of the interval its edge falls in.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn from_query_store<R: crate::read::NativeRead>(
    reader: &mut crate::query_store::Reader<R>,
    options: &SnapshotOptions,
) -> culprit_model::Result<WorkloadResult> {
    let mut result = read_query_store(reader, options).await?;
    let window = finish_query_store(reader, &mut result.coverage, options.window_in_minutes()).await?;
    result.database = Some(window.database);
    result.workload.window_hours = window.start.as_ref().zip(window.end.as_ref()).map(|_| window.hours);
    result.workload.window_start = window.start;
    result.workload.window_end = window.end;
    result.workload.population_catalog = reader.population_catalog().cloned();
    if let Some(timeline) = &mut result.workload.timeline {
        timeline.end = result.workload.window_end.clone().ok_or_else(crate::read::invalid_data)?;
    }
    Ok(result)
}
