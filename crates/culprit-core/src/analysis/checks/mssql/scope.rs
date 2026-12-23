//! A tuning fact may join runtime statistics only within the same positively identified native population.

use crate::{SnapshotDraft as Snapshot, Workload};
use culprit_model::WorkloadKind;
use culprit_mssql::workload_advice::QueryStorePolicy;

pub(crate) fn plan_workload(snapshot: &Snapshot) -> Option<&Workload> {
    let scope = &snapshot.mssql()?.tuning.as_ref()?.plan_scope;
    let workload = snapshot.workload.as_ref()?;
    let catalog = workload.population_catalog.as_ref()?;
    (workload.kind() == Some(WorkloadKind::IntervalHistory) && scope.qualifies(catalog, workload.population.as_ref()))
        .then_some(workload)
}

#[cfg(test)]
mod tests;
