//! Bind the driver's native recipe declarations to the installed host selectors.
use culprit_clickhouse_provider::{RecipeKind, SAFETY_POLICY_VERSION, component_version, declared_recipes};
use culprit_core::telemetry::{
    BuiltinRecipeSafety, FocusedRecipeKind, RecipeAdmission, RecipeDescriptor, RecipeSelector, SnapshotDataset,
    TelemetryCollection,
};
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;

const COLLECTION: TelemetryCollection = TelemetryCollection::Snapshot(SnapshotDataset::Operational);

pub(in crate::registry) fn telemetry_recipes() -> Vec<RecipeDescriptor> {
    declared_recipes()
        .map(|declared| {
            let (purpose, selector, subject) = match declared.kind {
                RecipeKind::Operational => {
                    (RecipePurpose::Baseline, RecipeSelector::Collection(COLLECTION), RecipeSubject::Database)
                }
                RecipeKind::RecordedExecution => (
                    RecipePurpose::Investigation,
                    RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
                    RecipeSubject::Database,
                ),
                RecipeKind::Activity => (
                    RecipePurpose::Baseline,
                    RecipeSelector::Collection(TelemetryCollection::Activity),
                    RecipeSubject::Database,
                ),
                RecipeKind::CurrentRequestWork => (
                    RecipePurpose::Investigation,
                    RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
                    RecipeSubject::Database,
                ),
                RecipeKind::NodeHealth => (
                    RecipePurpose::Baseline,
                    RecipeSelector::Collection(COLLECTION),
                    RecipeSubject::Shared(SharedResourceKind::Node),
                ),
            };
            let mut recipe = RecipeDescriptor {
                id: declared.id.into(),
                version: declared.version,
                purpose,
                selector,
                subjects: vec![subject],
                budget: declared.budget.clone(),
                admission: RecipeAdmission::Unqualified,
            };
            recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(policy(&recipe, declared.templates_sha256)));
            recipe
        })
        .collect()
}

fn policy(recipe: &RecipeDescriptor, templates_sha256: String) -> BuiltinRecipeSafety {
    BuiltinRecipeSafety {
        id: format!("{}.bounded-system-tables", recipe.id),
        version: SAFETY_POLICY_VERSION,
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: component_version(),
        templates_sha256,
        budget: recipe.budget.clone(),
    }
}
pub(in crate::registry) fn verify_builtin_safety(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(telemetry_recipes().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
}
#[cfg(feature = "collector")]
pub(in crate::registry) fn telemetry_profile_selectors() -> Vec<RecipeSelector> {
    vec![
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        RecipeSelector::Collection(TelemetryCollection::Activity),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::digest;

    #[test]
    fn registered_safety_refuses_the_previous_input_format_and_changed_templates() {
        for recipe in telemetry_recipes() {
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
