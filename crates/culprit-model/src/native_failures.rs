//! One intake window and position roster for native log events.
//! Acquisition bounds qualify collection. An event can predate the read.

use std::collections::BTreeSet;

use crate::{
    EngineId, EngineOwners, Result, SharedResourceIdentity, SharedResourceKind, ids::valid_evidence_key,
    plan::MAX_NATIVE_FAILURE_OBSERVATIONS,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(test)]
mod tests;

/// Native identity and disclosure policy for a retained event. The row owns its
/// event clock. A batch supplies only its independent acquisition bounds.
pub trait NativeFailureEvent: crate::EngineOwners<crate::EngineId> {
    /// What writes the log. For another engine, the same kind can stand for a single database or for several servers.
    const LOGGED_BY: SharedResourceKind = SharedResourceKind::Instance;

    fn position(&self) -> u32;
    fn valid_event(&self) -> bool;
    fn redact_event(&mut self);
    fn redact_event_for_sharing(&mut self) {
        self.redact_event();
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate, id = crate::EngineId, owner = Self::engine)]
pub struct NativeFailureBatch<Event> {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub resource: Option<SharedResourceIdentity>,
    pub observations: Vec<Event>,
}

impl<Event: EngineOwners<EngineId>> NativeFailureBatch<Event> {
    // An empty batch still belongs to the event type's registered engine.
    fn engine(&self) -> Option<EngineId> {
        Event::FIXED_OWNER
    }
}

impl<Event: NativeFailureEvent> NativeFailureBatch<Event> {
    /// Restore the original native order after transport. Directly supplied logs
    /// retain their input order, including valid non-contiguous positions.
    pub fn from_observations(
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<SharedResourceIdentity>,
        mut observations: Vec<Event>,
    ) -> Result<Self> {
        observations.sort_unstable_by_key(NativeFailureEvent::position);
        let batch = Self { source, observed_from, observed_until, resource, observations };
        batch.is_valid().then_some(batch).ok_or_else(|| crate::error_detail::CollectionStop::InvalidPage.error())
    }

    pub fn is_valid(&self) -> bool {
        let Some(engine) = self.engine() else { return false };
        if !valid_evidence_key(&self.source)
            || !self.has_utc_bounds()
            || self.observations.len() > MAX_NATIVE_FAILURE_OBSERVATIONS
        {
            return false;
        }
        let mut positions = BTreeSet::new();
        self.resource.as_ref().is_none_or(|resource| {
            resource.is_valid() && resource.kind == Event::LOGGED_BY && resource.engine == engine
        }) && self.observations.iter().all(|row| {
            let position = row.position();
            (position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS && positions.insert(position) && row.valid_event()
        })
    }

    pub fn redact(&mut self) {
        for row in &mut self.observations {
            row.redact_event();
        }
    }

    #[cfg(not(culprit_browser_catalog))]
    pub fn redact_for_sharing(&mut self) {
        for row in &mut self.observations {
            row.redact_event_for_sharing();
        }
        if let Some(resource) = &mut self.resource {
            crate::redact::redact_resource_identity(resource);
        }
    }

    fn has_utc_bounds(&self) -> bool {
        crate::parse_zero_offset(&self.observed_from)
            .is_ok_and(|from| crate::parse_zero_offset(&self.observed_until).is_ok_and(|until| from <= until))
    }
}
