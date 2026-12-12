//! Sharing masks unrecognized native labels without changing exact measurements or source/read qualification.
use super::redact_read_context;
use crate::{ResetMarker, Result, ServerInfo, telemetry::*};
use culprit_model::{SensitiveKind, StampLookup};

/// Keep the measured row even when its native label is untrusted. A broad
/// prefix match may classify a wait, but only a closed vocabulary can publish its name.
pub fn redact_wait_stat(wait: &mut crate::WaitStat, profile: &crate::Profile) {
    if crate::waits::known_category_class(&wait.category).is_none() {
        wait.category = culprit_model::REDACTED_PLACEHOLDER.into();
    }
    if let Some(name) = &wait.wait_type
        && crate::waits::known_category_class(name).is_none()
        && !declared_native_type(profile.id, name)
        && !crate::engines::native_spec_for_id(profile.id)
            .wait_display_labels()
            .iter()
            .any(|&key| culprit_model::i18n::matches_catalog_phrase(key, name))
    {
        wait.wait_type = None;
    }
}

fn declared_native_type(engine: &crate::EngineId, name: &str) -> bool {
    crate::engines::native_spec_for_id(engine).native_wait_mechanism(name).is_some()
}

pub(super) fn redact(
    mut read: Box<WaitCounterSnapshot>,
    owner: &ServerInfo,
    lookup: &StampLookup<'_>,
) -> Result<Box<WaitCounterSnapshot>> {
    let engine = owner.engine.clone();
    if !read.is_valid_for(engine.clone()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if read.pool_current.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(ObservationReadContext::Native { context }) = &mut read.context {
        redact_read_context(context, lookup);
    }
    for source in &mut read.sources {
        source.source = source_name(&source.source, lookup);
    }
    for row in &mut read.observations {
        row.source = source_name(&row.source, lookup);
        // Only a positively mapped native name establishes public schema semantics.
        if !declared_native_type(&engine, &row.wait_type) {
            row.wait_type = lookup.mask(SensitiveKind::WaitType, &row.wait_type);
        }
        if let ResetMarker::Generation(generation) = &mut row.reset {
            *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
        }
    }
    read.is_valid_for(engine.clone()).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub(super) fn source_name(source: &str, lookup: &StampLookup<'_>) -> String {
    if source == crate::source_id::WAITS { source.into() } else { lookup.mask(SensitiveKind::SourceName, source) }
}

#[cfg(test)]
mod tests;
