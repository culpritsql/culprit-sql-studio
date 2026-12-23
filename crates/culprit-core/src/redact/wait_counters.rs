//! Sharing keeps every wait's name and its exact measurements.

use crate::telemetry::WaitCounterSnapshot;
use culprit_model::{EngineId, StampLookup, error::Result};
use culprit_protocol::wait_semantics::WaitRules;

pub(super) fn redact_counters(
    read: Box<WaitCounterSnapshot>,
    owner: &EngineId,
    rules: &WaitRules,
    lookup: &StampLookup<'_>,
    sources: &mut super::SourceLabels<'_, '_>,
) -> Result<Box<WaitCounterSnapshot>> {
    culprit_protocol::redact::redact_wait_counters(read, owner, rules, lookup, |raw| sources.name(raw))
}

#[cfg(test)]
mod tests;
