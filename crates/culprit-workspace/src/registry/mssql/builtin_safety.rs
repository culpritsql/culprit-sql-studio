//! Only the exact safety policy on an installed SQL Server recipe can authorize its built-in read.
use culprit_core::{Result, telemetry::BuiltinRecipeSafety};

pub(super) fn policy(
    id: &str,
    version: u32,
    selector: culprit_core::telemetry::RecipeSelector,
    budget: &culprit_protocol::CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    culprit_mssql_provider::builtin_safety_policy(id, version, selector, budget)
}

pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    let registration = crate::registry::registration(culprit_core::engine_ids::MSSQL)?;
    Ok(registration.telemetry_recipes().iter().any(|recipe| policy.matches_registered_recipe(recipe)))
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
