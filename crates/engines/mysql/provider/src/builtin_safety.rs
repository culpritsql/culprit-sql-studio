//! Source-owned safety for bounded native metadata readers, distinct from measured target cost.
#[cfg(test)]
use crate::{connect::Flavor, native_profile::supported};
use culprit_core::telemetry::MysqlQuestion;
use culprit_core::{Result, telemetry::*};
#[cfg(test)]
pub(crate) const BUILTIN_SAFETY_IDS: &[&str] = &[
    "mysql.activity",
    "mysql.blocking",
    "mysql.current-request-work",
    "mysql.deadlock-history",
    "mysql.metadata-lock-context",
    "mysql.settings",
];

pub(crate) fn policy(
    id: &str,
    version: u32,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let purpose = match (id, &selector) {
        ("mysql.activity", RecipeSelector::Collection(TelemetryCollection::Activity)) => RecipePurpose::Baseline,
        ("mysql.deadlock-history", RecipeSelector::Collection(TelemetryCollection::DeadlockHistory)) => {
            RecipePurpose::Baseline
        }
        ("mysql.settings", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings))) => {
            RecipePurpose::Baseline
        }
        ("mysql.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking))
        | ("mysql.current-request-work", RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)) => {
            RecipePurpose::Investigation
        }
        ("mysql.metadata-lock-context", selector)
            if selector == &SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector() =>
        {
            RecipePurpose::Investigation
        }
        _ => return None,
    };
    Some(BuiltinRecipeSafety {
        id: format!("{id}.mysql84-mariadb118-safety"),
        version: 1,
        recipe_id: id.into(),
        recipe_version: version,
        purpose,
        selector,
        component: crate::component_version(),
        templates_sha256: templates(),
        budget: budget.clone(),
    })
}
fn templates() -> String {
    let parts = [
        include_str!("../Cargo.toml"),
        include_str!("../../../../../Cargo.lock"),
        include_str!("builtin_safety.rs"),
        include_str!("connect.rs"),
        include_str!("read.rs"),
        include_str!("read/accounting.rs"),
        include_str!("read/same_connection.rs"),
        include_str!("read/owned.rs"),
        include_str!("cancellation.rs"),
        include_str!("rows.rs"),
        include_str!("probe.rs"),
        include_str!("native/mod.rs"),
        include_str!("native_profile.rs"),
        include_str!("../../../../culprit-read/src/profile.rs"),
        include_str!("native/instance.rs"),
        include_str!("telemetry/mod.rs"),
        include_str!("telemetry/settings_profile.rs"),
        include_str!("telemetry/snapshot_io.rs"),
        include_str!("../../../../culprit-read/src/capture.rs"),
        include_str!("../../../../culprit-read/src/capture_buffer.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/frozen.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/mysql.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/snapshot.rs"),
        include_str!("../../../../culprit-protocol/src/event_history.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/snapshot_acquisition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/context.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/mysql.rs"),
        include_str!("native/settings.rs"),
        include_str!("../../knowledge/src/settings.rs"),
        include_str!("native/operational.rs"),
        include_str!("../../knowledge/src/operations.rs"),
        include_str!("../../knowledge/src/replication.rs"),
        include_str!("../../knowledge/src/replication_trends.rs"),
        include_str!("../../knowledge/src/incidents.rs"),
        include_str!("native/scheduled_events.rs"),
        include_str!("../../knowledge/src/jobs.rs"),
        include_str!("../../knowledge/src/jobs/sql.rs"),
        include_str!("../../knowledge/src/jobs/evidence.rs"),
        include_str!("telemetry/recipes.rs"),
        include_str!("native/activity.rs"),
        include_str!("native/activity/payload.rs"),
        include_str!("native/metadata.rs"),
        include_str!("native/local_context.rs"),
        include_str!("native/locks.rs"),
        include_str!("native/locks/selected.rs"),
        include_str!("native/locks/metadata_context.rs"),
        include_str!("telemetry/blocking/metadata_context.rs"),
        include_str!("../../knowledge/src/metadata_locks.rs"),
        include_str!("telemetry/activity.rs"),
        include_str!("telemetry/blocking.rs"),
        include_str!("telemetry/blocking/participants.rs"),
        include_str!("telemetry/blocking/edges.rs"),
        include_str!("deadlocks.rs"),
        include_str!("telemetry/events.rs"),
        include_str!("progress.rs"),
        include_str!("progress/native.rs"),
        include_str!("../../knowledge/src/activity.rs"),
        include_str!("../../knowledge/src/session_context.rs"),
        include_str!("../../knowledge/src/request_work.rs"),
    ];
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u64).to_le_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    digest(&bytes)
}
pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(crate::telemetry::recipes().iter().any(|recipe| {
        policy.matches_recipe(recipe)
            && matches!(&recipe.admission,RecipeAdmission::BuiltinSafety(selected) if selected.as_ref()==policy)
    }))
}
#[cfg(test)]
pub(crate) fn native_profile(
    approved: culprit_core::read_adapter::SourceProfileGuard,
) -> crate::native_profile::NativeProfile {
    use std::sync::Arc;

    let compiled_policy = approved
        .builtin_policy()
        .cloned()
        .map(|policy| Arc::new(move || verify(&policy)) as Arc<dyn Fn() -> Result<bool> + Send + Sync>);
    crate::native_profile::NativeProfile::new(approved.native_guard(), compiled_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_source_policies_preserve_unknown_cost_and_refuse_foreign_or_wider_authority() {
        let recipes = crate::telemetry::recipes();
        let selected = recipes
            .iter()
            .filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)))
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), BUILTIN_SAFETY_IDS.len());
        for recipe in selected {
            assert!(BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()), "{}", recipe.id);
            let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { panic!() };
            assert!(verify(policy).unwrap());
            for (flavor, version) in [
                (Flavor::Mysql, "8.4.6"),
                (Flavor::Mariadb, "11.8.9-MariaDB-ubu2404"),
                (Flavor::Mariadb, "5.5.5-11.8.3-MariaDB"),
            ] {
                assert!(supported(flavor, version));
            }
            for (flavor, version) in [
                (Flavor::Mysql, "8.0.42"),
                (Flavor::Mysql, "9.0.1"),
                (Flavor::Mysql, "8.4.1-1"),
                (Flavor::Mariadb, "11.4.9-MariaDB"),
                (Flavor::Mariadb, "11.8.9"),
                (Flavor::Mysql, "8.4"),
                (Flavor::Mysql, ""),
            ] {
                assert!(!supported(flavor, version));
            }
            let mut changed = policy.as_ref().clone();
            changed.templates_sha256 = digest(b"foreign-reader");
            assert!(!verify(&changed).unwrap());
            changed = policy.as_ref().clone();
            changed.budget.max_queries += 1;
            assert!(!verify(&changed).unwrap());
        }
        assert!(
            recipes
                .iter()
                .filter(|recipe| !BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()))
                .all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified))
        );
    }
}
