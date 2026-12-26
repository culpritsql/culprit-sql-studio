use super::*;
use culprit_model::plan::digest;
use culprit_postgres_provider::recipes::REGISTRATIONS;

fn guarded() -> Vec<&'static str> {
    REGISTRATIONS.iter().filter(|read| read.is_guarded()).map(|read| read.id).collect()
}

#[test]
fn only_the_exact_reader_policies_are_source_validated_and_neither_is_measured() {
    let recipes = crate::registry::postgres::recipes::declarations();
    let policies = recipes
        .iter()
        .filter_map(|recipe| match &recipe.admission {
            RecipeAdmission::BuiltinSafety(policy) => Some((recipe, policy)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(policies.len(), guarded().len());
    for (recipe, policy) in policies {
        assert!(recipe.is_valid());
        assert!(verify(policy).unwrap());
        assert!(guarded().contains(&recipe.id.as_str()), "{}", recipe.id);
        let read = REGISTRATIONS.iter().find(|read| read.id == recipe.id).unwrap();
        for major in 13..=19 {
            let approved = verify_native(policy, major * 10_000 + 6).is_ok();
            assert_eq!(approved, read.approved.contains(&major), "{} on {major}", recipe.id);
        }
        for fault in ["template", "component", "budget", "selector", "version", "recipe"] {
            let mut changed = policy.as_ref().clone();
            match fault {
                "template" => changed.templates_sha256 = digest(b"not-the-reader"),
                "component" => changed.component.version.as_mut().unwrap().push_str("-foreign"),
                "budget" => changed.budget.max_queries += 1,
                "selector" => {
                    changed.selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(
                        super::super::fixtures::foreign_dataset("mssql", "page-wait-targets"),
                    ))
                }
                "version" => changed.version += 1,
                "recipe" => changed.recipe_id = "postgres.timescale-jobs".into(),
                _ => unreachable!(),
            }
            assert!(!verify(&changed).unwrap(), "{fault}");
        }
    }
    assert!(
        recipes
            .iter()
            .filter(|recipe| !guarded().contains(&recipe.id.as_str()))
            .all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified))
    );
}

#[test]
fn no_pair_of_postgres_readers_can_borrow_each_others_approval() {
    let recipes = super::super::recipes::declarations();
    let policies = recipes
        .iter()
        .filter_map(|recipe| match &recipe.admission {
            RecipeAdmission::BuiltinSafety(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(policies.len(), guarded().len());
    for first in &policies {
        assert_eq!(first.version, 3);
        for second in &policies {
            if first.recipe_id == second.recipe_id {
                continue;
            }
            let mut mismatched = (*first).clone();
            mismatched.templates_sha256.clone_from(&second.templates_sha256);
            assert!(!verify(&mismatched).unwrap(), "{} accepted {}", first.recipe_id, second.recipe_id);
        }
    }
}
