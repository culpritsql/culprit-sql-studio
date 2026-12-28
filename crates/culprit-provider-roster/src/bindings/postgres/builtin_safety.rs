//! Validated built-in safety for existing native metadata readers, not measured CPU or cost receipts.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_host::native::recipes::{self, Registration, Releases};
use culprit_postgres_host::native::safety;

pub(super) fn policy(read: &Registration, selector: RecipeSelector) -> Option<BuiltinRecipeSafety> {
    if !read.is_guarded() {
        return None;
    }
    Some(BuiltinRecipeSafety {
        id: format!("{}.native-safety", read.id),
        version: 3,
        recipe_id: read.id.into(),
        recipe_version: read.version,
        purpose: read.purpose,
        selector,
        component: culprit_postgres_host::native::component_version(),
        templates_sha256: safety::fingerprint(read).ok()?,
        budget: read.limit.clone(),
    })
}
pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(&super::recipes::declarations()))
}
pub(crate) fn approved_releases(policy: &BuiltinRecipeSafety) -> Result<Releases> {
    verify(policy)?.then(|| recipes::approved(&policy.recipe_id)).ok_or_else(|| CollectionStop::SourceChanged.error())
}
#[cfg(test)]
pub(crate) fn verify_native(policy: &BuiltinRecipeSafety, version: u32) -> Result<()> {
    if !approved_releases(policy)?.contains(&(version / 10_000)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
