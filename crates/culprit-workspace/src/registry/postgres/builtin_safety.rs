//! Validated built-in safety for existing native metadata readers, not measured CPU or cost receipts.

use culprit_core::telemetry::NativeDataset;
use culprit_postgres_portable::capture::PostgresDataset;

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_provider::safety::{self, GuardedRead};
use culprit_protocol::CollectionBudget;
use culprit_protocol::RecipePurpose;

#[cfg(test)]
pub(crate) const BUILTIN_SAFETY_IDS: &[&str] = &[
    "postgres.activity",
    "postgres.blocking",
    "postgres.current-request-work",
    "postgres.maintenance-progress",
    "postgres.readable-secondary-recovery",
    "postgres.settings",
    "postgres.statement-counters",
    "postgres.transaction-metadata",
];

pub(crate) fn policy(
    recipe_id: &str,
    recipe_version: u32,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let (purpose, read) = match (recipe_id, &selector) {
        ("postgres.activity", RecipeSelector::Collection(TelemetryCollection::Activity)) => {
            (RecipePurpose::Baseline, GuardedRead::Activity)
        }
        ("postgres.settings", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings))) => {
            (RecipePurpose::Baseline, GuardedRead::Settings)
        }
        (
            "postgres.statement-counters",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::StatementCounters)),
        ) => (RecipePurpose::Baseline, GuardedRead::StatementCounters),
        ("postgres.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking)) => {
            (RecipePurpose::Investigation, GuardedRead::Blocking)
        }
        (
            "postgres.readable-secondary-recovery",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        ) => (RecipePurpose::Investigation, GuardedRead::SecondaryRecovery),
        (
            "postgres.transaction-metadata",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(
                NativeDataset::Postgres(PostgresDataset::TransactionMetadata),
            ))),
        ) => (RecipePurpose::Investigation, GuardedRead::TransactionMetadata),
        ("postgres.maintenance-progress", RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress)) => {
            (RecipePurpose::Investigation, GuardedRead::MaintenanceProgress)
        }
        ("postgres.current-request-work", RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)) => {
            (RecipePurpose::Investigation, GuardedRead::CurrentRequestWork)
        }
        _ => return None,
    };
    Some(BuiltinRecipeSafety {
        id: format!("{recipe_id}.native-18-safety"),
        version: 2,
        recipe_id: recipe_id.into(),
        recipe_version,
        purpose,
        selector,
        component: culprit_postgres_provider::component_version(),
        templates_sha256: safety::fingerprint(read, budget).ok()?,
        budget: budget.clone(),
    })
}
pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(super::recipes::declarations().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
}
pub(crate) fn validated_major(policy: &BuiltinRecipeSafety) -> Result<u32> {
    verify(policy)?.then_some(safety::TESTED_MAJOR).ok_or_else(|| CollectionStop::SourceChanged.error())
}
#[cfg(test)]
pub(crate) fn verify_native(policy: &BuiltinRecipeSafety, version: u32) -> Result<()> {
    if validated_major(policy)? != version / 10_000 {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
