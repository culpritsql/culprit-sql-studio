//! Retained counter relationships survive sharing without exposing native object/instance or arbitrary properties.
use crate::telemetry::{PERFORMANCE_COUNTER_WITHHELD_PROPERTY, PerformanceCounterProfile};
use culprit_model::StampLookup;
use culprit_model::{error::Result, native_counters::NativeCounterSet};

pub(super) fn redact(
    samples: Vec<NativeCounterSet>,
    profile: Option<&PerformanceCounterProfile>,
    lookup: &StampLookup<'_>,
) -> Result<Vec<NativeCounterSet>> {
    culprit_model::redact::redact_resource_counters(
        samples,
        PERFORMANCE_COUNTER_WITHHELD_PROPERTY,
        |sample| match profile.filter(|profile| profile.matches(sample)) {
            Some(profile) => {
                profile.validate(sample)?;
                Ok(true)
            }
            None => Ok(false),
        },
        lookup,
    )
}

#[cfg(test)]
mod tests;
