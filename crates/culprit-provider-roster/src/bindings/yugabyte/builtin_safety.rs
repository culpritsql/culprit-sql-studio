//! Validated built-in safety for the reads that a collector may start on its own, not measured CPU or cost receipts.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::releases::Releases;
use culprit_yugabyte_host::native::safety;
use culprit_yugabyte_knowledge::{family::declared::Declared, probe::Probe, reads};

pub(super) fn policy(read: &Declared<Probe>, selector: RecipeSelector) -> Option<BuiltinRecipeSafety> {
    if !read.is_guarded() {
        return None;
    }
    Some(BuiltinRecipeSafety {
        id: format!("{}.native-safety", read.id),
        version: 1,
        recipe_id: read.id.into(),
        recipe_version: read.version,
        purpose: read.purpose,
        selector,
        component: culprit_yugabyte_host::native::component_version(),
        templates_sha256: safety::fingerprint(read).ok()?,
        budget: read.limit.clone(),
    })
}

pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(&super::recipes::declarations()))
}

pub(crate) fn approved_releases(policy: &BuiltinRecipeSafety) -> Result<Releases> {
    verify(policy)?.then(|| reads::approved(&policy.recipe_id)).ok_or_else(|| CollectionStop::SourceChanged.error())
}

#[cfg(test)]
mod tests;
