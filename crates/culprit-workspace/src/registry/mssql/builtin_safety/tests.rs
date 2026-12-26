use super::*;
use culprit_core::telemetry::{RecipeAdmission, RecipeSelector, TelemetryCollection};
use culprit_model::plan::digest;
use culprit_mssql::activity::profile::supports_builtin_census;

#[test]
fn only_bounded_dmv_and_catalog_metadata_readers_are_source_validated_and_page_headers_stay_unqualified() {
    let registration = crate::registry::registration(culprit_portable_roster::engine_ids::MSSQL).unwrap();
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
                    let foreign = super::super::saved::foreign_dataset("mysql", "runtime-distributions");
                    changed.selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(foreign))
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
