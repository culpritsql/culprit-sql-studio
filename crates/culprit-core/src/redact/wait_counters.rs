//! Sharing masks unrecognized native labels without changing exact measurements or source/read qualification.

use crate::telemetry::*;
use culprit_model::StampLookup;
#[cfg(test)]
use culprit_model::time::ResetMarker;
use culprit_model::{ServerInfo, error::Result};

/// Keep the measured row even when its native label is untrusted. A broad
/// prefix match may classify a wait, but only a closed vocabulary can publish its name.
pub fn redact_wait_stat(wait: &mut crate::WaitStat, profile: &culprit_model::Profile) {
    let native = crate::engines::native_spec_for_id(profile.id);
    culprit_protocol::redact::redact_wait_stat(wait, native.wait_rules(), |name| {
        native.waits().display_labels.iter().any(|&key| culprit_model::i18n::matches_catalog_phrase(key, name))
    });
}

pub(super) fn redact(
    read: Box<WaitCounterSnapshot>,
    owner: &ServerInfo,
    lookup: &StampLookup<'_>,
    sources: &mut super::SourceLabels<'_, '_>,
) -> Result<Box<WaitCounterSnapshot>> {
    let native = crate::engines::native_spec_for_id(&owner.engine);
    culprit_protocol::redact::redact_wait_counters(read, &owner.engine, native.wait_rules(), lookup, |raw| {
        sources.name(raw)
    })
}

#[cfg(test)]
mod tests;
