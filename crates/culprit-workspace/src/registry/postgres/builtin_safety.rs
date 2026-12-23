//! Validated built-in safety for existing native metadata readers, not measured CPU or cost receipts.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_provider::{recipes::Registration, safety};

pub(super) fn policy(read: &Registration, selector: RecipeSelector) -> Option<BuiltinRecipeSafety> {
    if !read.guarded {
        return None;
    }
    Some(BuiltinRecipeSafety {
        id: format!("{}.native-18-safety", read.id),
        version: 2,
        recipe_id: read.id.into(),
        recipe_version: read.version,
        purpose: read.purpose,
        selector,
        component: culprit_postgres_provider::component_version(),
        templates_sha256: safety::fingerprint(read).ok()?,
        budget: read.limit.clone(),
    })
}
pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(&super::recipes::declarations()))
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
