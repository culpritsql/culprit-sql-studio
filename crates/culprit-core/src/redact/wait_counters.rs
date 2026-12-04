//! Sharing masks unrecognized native labels without changing exact measurements or source/read qualification.
use super::{opaque, redact_read_context};
use crate::{ResetMarker, Result, ServerInfo, telemetry::*};

pub(super) fn redact(mut read: Box<WaitCounterSnapshot>, owner: &ServerInfo) -> Result<Box<WaitCounterSnapshot>> {
    let engine = owner.engine.clone();
    if !read.is_valid_for(engine.clone()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if read.pool_current.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(ObservationReadContext::Native { context }) = &mut read.context {
        redact_read_context(context);
    }
    for source in &mut read.sources {
        source.source = source_name(&source.source);
    }
    for row in &mut read.observations {
        row.source = source_name(&row.source);
        // Only a positively mapped native name establishes public schema semantics.
        if crate::engines::native_spec_for_id(&engine).native_wait_mechanism(&row.wait_type).is_none() {
            row.wait_type = opaque(&row.wait_type);
        }
        if let ResetMarker::Generation(generation) = &mut row.reset {
            *generation = opaque(generation);
        }
    }
    read.is_valid_for(engine.clone()).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub(super) fn source_name(source: &str) -> String {
    if source == crate::source_id::WAITS { source.into() } else { opaque(source) }
}

#[cfg(test)]
mod tests;
