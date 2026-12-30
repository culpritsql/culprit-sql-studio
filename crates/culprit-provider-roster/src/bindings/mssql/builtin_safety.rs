//! Bind the native SQL owner's guarded read to the installed selector and budget.
use culprit_core::telemetry::{BuiltinRecipeSafety, RecipeSelector};
use culprit_model::error::Result;
use culprit_mssql_host::native::{capture_recipes::CaptureRead, safety};
use culprit_protocol::CollectionBudget;

pub(super) fn policy(
    recipe: &CaptureRead,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    if !recipe.builtin_safety {
        return None;
    }
    Some(BuiltinRecipeSafety {
        id: format!("{}.sql16-azure-safety", recipe.id),
        version: 2,
        recipe_id: recipe.id.into(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector,
        component: culprit_mssql_host::native::component_version(),
        templates_sha256: safety::fingerprint(&recipe.sql, budget).ok()?,
        budget: budget.clone(),
    })
}

pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(super::recipes::registered_declarations()))
}

/// The reads that come with a built-in profile, as each one says itself.
#[cfg(test)]
pub(crate) fn builtin_safety_ids() -> std::collections::BTreeSet<&'static str> {
    use culprit_mssql_host::native::capture_recipes::DECLARED;
    DECLARED.iter().filter(|read| read.builtin_safety).map(|read| read.id).collect()
}

#[cfg(test)]
mod tests;
