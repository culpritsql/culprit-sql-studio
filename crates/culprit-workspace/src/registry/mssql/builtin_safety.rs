//! Validated built-in safety for bounded SQL Server and Azure SQL metadata readers, not measured CPU or cost receipts.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlFocusedRecipeKind, MssqlQuestion};

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql_provider::safety::{self, GuardedRead};
use culprit_protocol::CollectionBudget;

pub(super) fn policy(
    recipe_id: &str,
    recipe_version: u32,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let read = match (recipe_id, &selector) {
        ("mssql.activity", RecipeSelector::Collection(TelemetryCollection::Activity)) => GuardedRead::Activity,
        ("mssql.deadlock-history", RecipeSelector::Collection(TelemetryCollection::DeadlockHistory)) => {
            GuardedRead::DeadlockHistory
        }
        ("mssql.settings", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings))) => {
            GuardedRead::Settings
        }
        ("mssql.cleanup", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup))) => {
            GuardedRead::Cleanup
        }
        (
            "mssql.operational",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        ) => GuardedRead::Operational,
        (
            "mssql.memory-failures",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::MemoryFailures,
            )))),
        ) => GuardedRead::MemoryFailures,
        (
            "mssql.wait-counters",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::WaitCounters,
            )))),
        ) => GuardedRead::WaitCounters,
        ("mssql.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking)) => GuardedRead::Blocking,
        (
            "mssql.cache-entry-memory",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)),
        ) => GuardedRead::CacheEntryMemory,
        (
            "mssql.current-execution-profile",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::CurrentExecutionProfile,
            )))),
        ) => GuardedRead::CurrentExecutionProfile,
        (
            "mssql.readable-secondary-recovery",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        ) => GuardedRead::ReadableSecondaryRecovery,
        (
            "mssql.focused-compiler-admission",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        ) => GuardedRead::FocusedCompilerAdmission,
        (
            "mssql.focused-shared-compiler-admission",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        ) => GuardedRead::FocusedSharedCompilerAdmission,
        (
            "mssql.focused-request-memory",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory)),
        ) => GuardedRead::FocusedRequestMemory,
        (
            "mssql.current-request-memory",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::CurrentRequestMemory,
            )))),
        ) => GuardedRead::CurrentRequestMemory,
        (
            "mssql.focused-page-wait",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        ) => GuardedRead::FocusedPageWait,
        (
            "mssql.focused-shared-tempdb-page-wait",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        ) => GuardedRead::FocusedSharedTempDbPageWait,
        (
            "mssql.focused-page-task-holders",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)),
        ) => GuardedRead::FocusedPageTaskHolders,
        (
            "mssql.focused-page-wait-writers",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)),
        ) => GuardedRead::FocusedPageWaitWriters,
        (
            "mssql.page-wait-tasks",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks)),
        ) => GuardedRead::PageWaitTasks,
        (
            "mssql.hyperscale-log-components",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::HyperscaleLogComponents,
            )))),
        ) => GuardedRead::HyperscaleLogComponents,
        ("mssql.current-request-work", RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)) => {
            GuardedRead::CurrentRequestWork
        }
        (
            "mssql.retained-plans",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)),
        ) => GuardedRead::RetainedPlans,
        (
            "mssql.task-space",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::TaskSpace,
            )))),
        ) => GuardedRead::TaskSpace,
        (
            "mssql.query-compilation",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::QueryCompilation,
            )))),
        ) => GuardedRead::QueryCompilation,
        ("mssql.worker-starvation", selector)
            if selector == &SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() =>
        {
            GuardedRead::WorkerStarvation
        }
        ("mssql.system-health-deadlocks", RecipeSelector::Collection(TelemetryCollection::DeadlockHistory)) => {
            GuardedRead::SystemHealthDeadlocks
        }
        (
            "mssql.shared-operational",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        ) => GuardedRead::SharedOperational,
        (
            "mssql.instance-wait-counters",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::WaitCounters,
            )))),
        ) => GuardedRead::InstanceWaitCounters,
        _ => return None,
    };
    Some(BuiltinRecipeSafety {
        id: format!("{recipe_id}.sql16-azure-safety"),
        version: 2,
        recipe_id: recipe_id.into(),
        recipe_version,
        purpose: read.purpose(),
        selector,
        component: culprit_mssql_provider::component_version(),
        templates_sha256: safety::fingerprint(read, budget).ok()?,
        budget: budget.clone(),
    })
}

pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(super::recipes::registered_declarations().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
}

#[cfg(test)]
pub(crate) const BUILTIN_SAFETY_IDS: &[&str] = &[
    "mssql.activity",
    "mssql.blocking",
    "mssql.cache-entry-memory",
    "mssql.cleanup",
    "mssql.current-execution-profile",
    "mssql.current-request-memory",
    "mssql.current-request-work",
    "mssql.deadlock-history",
    "mssql.focused-compiler-admission",
    "mssql.focused-page-task-holders",
    "mssql.focused-page-wait",
    "mssql.focused-page-wait-writers",
    "mssql.focused-request-memory",
    "mssql.focused-shared-compiler-admission",
    "mssql.focused-shared-tempdb-page-wait",
    "mssql.hyperscale-log-components",
    "mssql.instance-wait-counters",
    "mssql.memory-failures",
    "mssql.operational",
    "mssql.page-wait-tasks",
    "mssql.query-compilation",
    "mssql.readable-secondary-recovery",
    "mssql.retained-plans",
    "mssql.settings",
    "mssql.shared-operational",
    "mssql.system-health-deadlocks",
    "mssql.task-space",
    "mssql.wait-counters",
    "mssql.worker-starvation",
];

#[cfg(test)]
mod tests;
