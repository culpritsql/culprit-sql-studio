//! Event-file format and input limits are checked before passing bytes to an admitted codec.
use culprit_model::plan::{NativeLogLimits, NativePlanFacts};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, Error, Result, format, t};

use crate::PlanScope;

pub fn parse_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    tag: &str,
    bytes: &[u8],
    limits: &NativeLogLimits,
    scope: PlanScope<'_, F, E>,
) -> Result<E> {
    parse_in_with_policy(tag, bytes, limits, scope).map(|(batch, _)| batch)
}

/// Keep the admitted event codec's policy with its result for presentation of embedded deadlocks.
pub fn parse_in_with_policy<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    tag: &str,
    bytes: &[u8],
    limits: &NativeLogLimits,
    scope: PlanScope<'_, F, E>,
) -> Result<(E, &'static culprit_model::PlanPolicy)> {
    if !limits.is_valid() {
        return Err(Error::invalid(t!("engine.events.invalid_limits")));
    }
    if bytes.len() > limits.input_bytes {
        return Err(Error::invalid(t!("engine.events.too_large", bytes = format::count(limits.input_bytes as f64))));
    }
    let (owner, registration) = scope
        .registrations
        .iter()
        .find_map(|owner| owner.events.iter().find(|codec| codec.tag == tag).map(|codec| (owner, codec)))
        .ok_or(EngineRefusal::InvalidSource)?;
    scope.registration(owner.id)?;
    let codec = registration.codec.ok_or_else(|| EngineRefusal::ParserNotInstalled { id: owner.id.clone() })?;
    let batch = codec.parse(bytes, limits)?;
    scope.admit_value(&batch)?;
    Ok((batch, owner.policy))
}
