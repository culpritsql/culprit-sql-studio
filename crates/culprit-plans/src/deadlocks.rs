//! Pasted deadlock detection and bounded decoding through the selected registration.
use culprit_model::plan::{Claim, ClockWitness, Deadlock, NativePlanFacts};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, Error, Result, t};

use crate::PlanScope;

pub fn parse_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    text: &str,
    clock: Option<ClockWitness>,
    scope: PlanScope<'_, F, E>,
) -> Result<Vec<Deadlock>> {
    parse_in_with_policy(text, clock, scope).map(|(batch, _)| batch)
}

pub fn parse_in_with_policy<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    text: &str,
    clock: Option<ClockWitness>,
    scope: PlanScope<'_, F, E>,
) -> Result<(Vec<Deadlock>, &'static culprit_model::PlanPolicy)> {
    if text.len() > 8 * 1024 * 1024 {
        return Err(Error::invalid(t!("engine.deadlocks.too_large")));
    }
    let detected = text.trim_start_matches('\u{feff}').trim();
    let (owner, registration) = scope
        .registrations
        .iter()
        .flat_map(|owner| owner.deadlocks.iter().map(move |codec| (owner, codec)))
        .filter(|(_, codec)| (codec.detect)(detected) != Claim::NoMatch)
        .min_by_key(|(_, codec)| codec.priority)
        .ok_or_else(|| {
            Error::invalid(t!("engine.deadlocks.none_found")).with_hint(t!("engine.deadlocks.none_found_hint"))
        })?;
    scope.registration(owner.id)?;
    let codec = registration.codec.ok_or_else(|| EngineRefusal::ParserNotInstalled { id: owner.id.clone() })?;
    let mut batch = codec.parse(text, clock)?;
    if batch.is_empty() {
        return Err(Error::invalid(t!("engine.deadlocks.none_found")).with_hint(t!("engine.deadlocks.none_found_hint")));
    }
    scope.admit_value(&batch)?;
    for item in &mut batch {
        item.source = "pasted".into();
    }
    Ok((batch, owner.policy))
}
