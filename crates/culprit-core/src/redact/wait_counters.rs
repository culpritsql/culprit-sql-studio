//! Sharing masks unrecognized native labels without changing exact measurements or source/read qualification.

use super::redact_read_context;
use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{SensitiveKind, StampLookup};
use culprit_model::{ServerInfo, error::Result, time::ResetMarker};
use culprit_protocol::ObservationReadContext;

/// Keep the measured row even when its native label is untrusted. A broad
/// prefix match may classify a wait, but only a closed vocabulary can publish its name.
pub fn redact_wait_stat(wait: &mut crate::WaitStat, profile: &culprit_model::Profile) {
    if culprit_model::wait_categories::known_category_class(&wait.category).is_none() {
        wait.category = culprit_model::REDACTED_PLACEHOLDER.into();
    }
    if let Some(name) = &wait.wait_type
        && culprit_model::wait_categories::known_category_class(name).is_none()
        && !declared_native_type(profile.id, name)
        && !crate::engines::native_spec_for_id(profile.id)
            .waits()
            .display_labels
            .iter()
            .any(|&key| culprit_model::i18n::matches_catalog_phrase(key, name))
    {
        wait.wait_type = None;
    }
}

fn declared_native_type(engine: &culprit_model::EngineId, name: &str) -> bool {
    crate::engines::native_spec_for_id(engine).wait_rules().mechanism(name).is_some()
}

pub(super) fn redact(
    mut read: Box<WaitCounterSnapshot>,
    owner: &ServerInfo,
    lookup: &StampLookup<'_>,
    sources: &mut super::SourceLabels<'_, '_>,
) -> Result<Box<WaitCounterSnapshot>> {
    let engine = owner.engine.clone();
    if checked_wait_counters(&read, &engine).is_none() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if read.pool_current.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(ObservationReadContext::Native { context }) = &mut read.context {
        redact_read_context(context, lookup);
    }
    for source in &mut read.sources {
        source.source = sources.name(&source.source);
    }
    for row in &mut read.observations {
        row.source = sources.name(&row.source);
        // Only a positively mapped native name establishes public schema semantics.
        if !declared_native_type(&engine, &row.wait_type) {
            row.wait_type = lookup.mask(SensitiveKind::WaitType, &row.wait_type);
        }
        if let ResetMarker::Generation(generation) = &mut row.reset {
            *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
        }
    }
    checked_wait_counters(&read, &engine).ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(read)
}

#[cfg(test)]
mod tests;
