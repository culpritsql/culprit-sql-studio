//! The scheduled baseline is limited to this compiled set of bounded system-table reads.
use crate::{component_version, queries, telemetry};
use culprit_core::{Result, telemetry::*};
use std::sync::OnceLock;

pub(crate) fn policy(recipe: &RecipeDescriptor) -> BuiltinRecipeSafety {
    static TEMPLATES: OnceLock<String> = OnceLock::new();
    let hash = TEMPLATES.get_or_init(|| {
        let templates = [
            include_str!("../../../../Cargo.lock"),
            include_str!("safety.rs"),
            include_str!("lib.rs"),
            include_str!("../../../culprit-core/src/telemetry/clickhouse/execution_context.rs"),
            include_str!("client.rs"),
            include_str!("telemetry.rs"),
            include_str!("identity.rs"),
            include_str!("health.rs"),
            include_str!("queries.rs"),
            &culprit_core::telemetry::CLICKHOUSE_PROFILE_EVENTS.join(","),
            include_str!("workload.rs"),
            include_str!("telemetry/followup.rs"),
            include_str!("telemetry/activity.rs"),
            include_str!("telemetry/node.rs"),
            include_str!("../../../culprit-core/src/telemetry/clickhouse/pressure.rs"),
            include_str!("telemetry/activity/witness.rs"),
            include_str!("sql/current_work.sql"),
            queries::QUERY_SAMPLES,
            queries::EXECUTION,
            queries::PART_HISTORY,
            queries::PART_RETENTION,
            crate::recorded_plans::TERMINAL_PLANS,
            include_str!("recorded_plans.rs"),
            queries::IDENTITY,
            queries::NODE_MINUTES,
            queries::WORKER_POOL_WINDOW,
            include_str!("../../../culprit-core/src/telemetry/clickhouse/worker_pool.rs"),
            queries::ACTIVITY_MINUTES,
            queries::DISK_SPACE,
            queries::PART_MINUTES,
            queries::VIEW_EVENTS,
            queries::WORKER_EXECUTIONS,
            queries::DISTRIBUTED_REGRESSIONS,
            queries::EXECUTION_PRESSURE,
            include_str!("../../../culprit-core/src/telemetry/clickhouse/execution_pressure.rs"),
            queries::FAILURES,
            queries::ACTIVE_PARTS,
            queries::MERGES,
            queries::MUTATIONS,
            queries::REPLICAS,
            queries::REPLICATION_QUEUE,
            queries::DISTRIBUTION_QUEUE,
            queries::ASYNC_INSERTS,
            queries::WORKLOAD,
        ];
        digest(templates.join("\0").as_bytes())
    });
    BuiltinRecipeSafety {
        id: format!("{}.bounded-system-tables", recipe.id),
        version: 2,
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: component_version(),
        templates_sha256: hash.clone(),
        budget: recipe.budget.clone(),
    }
}
pub fn verify_builtin_safety(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(telemetry::telemetry_recipes().iter().any(|recipe| {
        policy.matches_recipe(recipe)
            && matches!(&recipe.admission,RecipeAdmission::BuiltinSafety(expected) if expected.as_ref()==policy)
    }))
}
pub fn telemetry_profile_selectors() -> Vec<RecipeSelector> {
    vec![
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        RecipeSelector::Collection(TelemetryCollection::Activity),
    ]
}
