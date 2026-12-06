//! Validated built-in safety for bounded SQL Server and Azure SQL metadata readers, not measured CPU or cost receipts.
use culprit_core::{Result, telemetry::*};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::focused_recipe::MssqlFocusedRecipeKind;
use culprit_mssql::source_read::MssqlQuestion;

pub(super) fn policy(
    recipe_id: &str,
    recipe_version: u32,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let purpose = match (recipe_id, &selector) {
        ("mssql.activity", RecipeSelector::Collection(TelemetryCollection::Activity)) => RecipePurpose::Baseline,
        (
            "mssql.deadlock-history" | "mssql.system-health-deadlocks",
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        ) => RecipePurpose::Baseline,
        ("mssql.settings", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)))
        | ("mssql.cleanup", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)))
        | (
            "mssql.operational" | "mssql.shared-operational",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        )
        | (
            "mssql.memory-failures",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::MemoryFailures,
            ))),
        )
        | (
            "mssql.wait-counters" | "mssql.instance-wait-counters",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::WaitCounters,
            ))),
        ) => RecipePurpose::Baseline,
        ("mssql.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking))
        | (
            "mssql.cache-entry-memory",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)),
        )
        | (
            "mssql.current-execution-profile",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::CurrentExecutionProfile,
            ))),
        )
        | (
            "mssql.readable-secondary-recovery",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        )
        | (
            "mssql.focused-compiler-admission",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        )
        | (
            "mssql.focused-shared-compiler-admission",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission)),
        )
        | (
            "mssql.focused-request-memory",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory)),
        )
        | (
            "mssql.current-request-memory",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::CurrentRequestMemory,
            ))),
        )
        | (
            "mssql.focused-page-wait",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        )
        | (
            "mssql.focused-shared-tempdb-page-wait",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)),
        )
        | (
            "mssql.focused-page-task-holders",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)),
        )
        | (
            "mssql.focused-page-wait-writers",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)),
        )
        | (
            "mssql.page-wait-tasks",
            RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks)),
        )
        | (
            "mssql.hyperscale-log-components",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::HyperscaleLogComponents,
            ))),
        )
        | ("mssql.current-request-work", RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork))
        | (
            "mssql.retained-plans",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)),
        )
        | (
            "mssql.task-space",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace))),
        )
        | (
            "mssql.query-compilation",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
                MssqlDataset::QueryCompilation,
            ))),
        ) => RecipePurpose::Investigation,
        ("mssql.worker-starvation", selector)
            if selector == &SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() =>
        {
            RecipePurpose::Investigation
        }
        _ => return None,
    };
    Some(BuiltinRecipeSafety {
        id: format!("{recipe_id}.sql16-azure-safety"),
        version: 1,
        recipe_id: recipe_id.into(),
        recipe_version,
        purpose,
        selector,
        component: culprit_mssql_provider::component_version(),
        templates_sha256: template_fingerprint(),
        budget: budget.clone(),
    })
}

fn template_fingerprint() -> String {
    static FINGERPRINT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    FINGERPRINT.get_or_init(compute_template_fingerprint).clone()
}

fn compute_template_fingerprint() -> String {
    let sources = [
        include_str!("../../../../engines/mssql/provider/Cargo.toml"),
        include_str!("../../../../../Cargo.lock"),
        include_str!("builtin_safety.rs"),
        include_str!("../mssql.rs"),
        include_str!("recipes/profiles.rs"),
        include_str!("logical.rs"),
        include_str!("cache.rs"),
        include_str!("../../../../culprit-read/src/profile.rs"),
        include_str!("../../../../engines/mssql/knowledge/src/activity/profile.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/census.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/logical_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/retained_history_source.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/settings_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/cache_entry_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/blocking.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/cleanup_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/execution_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/worker_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/recovery_capture.rs"),
        include_str!("../../../../culprit-core/src/facts/mssql/task_capture.rs"),
        include_str!("../../../../engines/mssql/provider/src/read.rs"),
        include_str!("../../../../engines/mssql/provider/src/local_source.rs"),
        include_str!("../../../../engines/mssql/provider/src/instance.rs"),
        include_str!("../../../../engines/mssql/provider/src/probe.rs"),
        include_str!("../../../../engines/mssql/provider/src/settings.rs"),
        include_str!("../../../../engines/mssql/provider/src/settings/frame.rs"),
        include_str!("../../../../engines/mssql/provider/src/database_properties.rs"),
        include_str!("../../../../engines/mssql/provider/src/operations.rs"),
        include_str!("../../../../engines/mssql/provider/src/operations/native.rs"),
        include_str!("../../../../engines/mssql/provider/src/storage_io.rs"),
        include_str!("../../../../engines/mssql/provider/src/queues.rs"),
        include_str!("../../../../engines/mssql/provider/src/open_transactions.rs"),
        include_str!("../../../../engines/mssql/provider/src/version_store.rs"),
        include_str!("../../../../engines/mssql/provider/src/version_store/persistent.rs"),
        include_str!("../../../../engines/mssql/provider/src/memory_failures.rs"),
        include_str!("../../../../engines/mssql/provider/src/oom_events.rs"),
        include_str!("../../../../engines/mssql/provider/src/waits.rs"),
        include_str!("../../../../engines/mssql/provider/src/page_waits.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/mod.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/sql.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/capture.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/database_context.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/census_scope.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/blocking.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/blocking/metadata_locks.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/participants.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/current_execution_profile.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/readable_secondary_recovery.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/readable_secondary_recovery/redo.rs"),
        include_str!("../../../../engines/mssql/provider/src/cache_entry_memory.rs"),
        include_str!("../../../../engines/mssql/provider/src/cache_entry_memory/sql.rs"),
        include_str!("../../../../engines/mssql/provider/src/deadlocks.rs"),
        include_str!("../../../../engines/mssql/provider/src/deadlocks/native.rs"),
        include_str!("../../../../engines/mssql/provider/src/deadlocks/database.rs"),
        include_str!("../../../../engines/mssql/provider/src/deadlocks/system_health.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/mod.rs"),
        include_str!("recipes.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/activity/mod.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/cleanup.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/events.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/blocking.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/cache_entry_memory.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/current_execution_profile.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/hyperscale_log_components.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/readable_secondary_recovery.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/worker_starvation.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/compiler_admission.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/request_memory.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/page_waits.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/page_holders.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/page_writers.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/writers.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/writers/plan.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/writers/sql.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/holders/mod.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/holders/decode.rs"),
        include_str!("../../../../engines/mssql/provider/src/activity/page_targets/holders/sql.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/current_request_work.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/retained_definitions.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/task_space.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/compilation.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/streamed.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/streamed/cache.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/state.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/state/local_operational.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/settings.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/state/wait_counters.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/subject.rs"),
        include_str!("../../../../engines/mssql/provider/src/telemetry/point.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/snapshot_acquisition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/context.rs"),
        include_str!("../../../../culprit-core/src/telemetry/observation.rs"),
        include_str!("../../../../culprit-core/src/telemetry/source_partition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/native_read_context.rs"),
        include_str!("../../../../culprit-core/src/telemetry/mssql/cache_entry_memory.rs"),
        include_str!("../../../../culprit-core/src/telemetry/mssql/current_execution_profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/readable_secondary_recovery.rs"),
    ];
    let mut bytes = Vec::new();
    for source in sources {
        bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
        bytes.extend_from_slice(source.as_bytes());
    }
    digest(&bytes)
}

pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(super::recipes::declarations().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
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
mod tests {
    use super::*;
    use culprit_core::telemetry::*;
    use culprit_mssql::activity::profile::supports_builtin_census;

    #[test]
    fn only_bounded_dmv_and_catalog_metadata_readers_are_source_validated_and_page_headers_stay_unqualified() {
        let registration = crate::registry::registration(culprit_core::engine_ids::MSSQL).unwrap();
        let recipes = registration.telemetry_recipes();
        let policies = recipes
            .iter()
            .filter_map(|recipe| match &recipe.admission {
                RecipeAdmission::BuiltinSafety(policy) => Some((recipe, policy)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(policies.len(), BUILTIN_SAFETY_IDS.len());
        for (recipe, policy) in policies {
            assert!(recipe.is_valid());
            assert!(verify(policy).unwrap());
            assert!(BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()), "{}", recipe.id);
            for (edition, major) in [(3, 16), (2, 16), (5, 12), (8, 12), (8, 16)] {
                assert!(supports_builtin_census(edition, major));
            }
            for (edition, major) in [(3, 15), (3, 17), (1, 16), (5, 11)] {
                assert!(!supports_builtin_census(edition, major));
            }
            for fault in ["template", "component", "budget", "selector", "version", "recipe"] {
                let mut changed = policy.as_ref().clone();
                match fault {
                    "template" => changed.templates_sha256 = digest(b"not-the-reader"),
                    "component" => changed.component.version.as_mut().unwrap().push_str("-foreign"),
                    "budget" => changed.budget.max_queries += 1,
                    "selector" => {
                        changed.selector = SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector()
                    }
                    "version" => changed.version += 1,
                    "recipe" => changed.recipe_id = "mssql.page-wait-targets".into(),
                    _ => unreachable!(),
                }
                assert!(!verify(&changed).unwrap(), "{fault}");
            }
        }
        assert!(
            recipes
                .iter()
                .filter(|recipe| !BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()))
                .all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified))
        );
    }
}
