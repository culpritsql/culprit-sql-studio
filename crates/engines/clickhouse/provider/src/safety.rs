//! The scheduled baseline is limited to this compiled set of bounded system-table reads.
use crate::{component_version, telemetry};
use culprit_clickhouse_knowledge::reads::Recipe;
use culprit_core::{Result, telemetry::*};

mod drivers;

pub(crate) fn policy(recipe: &RecipeDescriptor, declared: &Recipe) -> BuiltinRecipeSafety {
    BuiltinRecipeSafety {
        id: format!("{}.bounded-system-tables", recipe.id),
        version: 3,
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: component_version(),
        templates_sha256: declared_read_fingerprint(
            drivers::RESOLVED,
            crate::client::READ_SETTINGS,
            declared.templates(),
        ),
        budget: recipe.budget.clone(),
    }
}
pub fn verify_builtin_safety(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(telemetry::telemetry_recipes().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
}
pub fn telemetry_profile_selectors() -> Vec<RecipeSelector> {
    vec![
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        RecipeSelector::Collection(TelemetryCollection::Activity),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_safety_refuses_the_previous_input_format_and_changed_templates() {
        for recipe in telemetry::telemetry_recipes() {
            let RecipeAdmission::BuiltinSafety(mut policy) = recipe.admission else {
                panic!("expected built-in safety");
            };
            assert!(verify_builtin_safety(&policy).unwrap());
            policy.version = 2;
            assert!(!verify_builtin_safety(&policy).unwrap());
            policy.version = 3;
            policy.templates_sha256 = digest(b"changed statement");
            assert!(!verify_builtin_safety(&policy).unwrap());
        }
    }
}
