//! Exact capacity incidents share the scan policy and require a database-scoped, identity-bound native row.
use super::MeasurementScope;
use culprit_model::catalog::NativeCatalogCounters;
use culprit_model::resources::{LowSequenceHeadroom, SequenceCapacity};

pub(super) fn capacity_steps(
    row: &crate::Observation,
    point: &NativeCatalogCounters,
    sequence: &SequenceCapacity,
) -> Option<u16> {
    if !point.is_valid() || row.key != point.catalog.key().ok()? || point.counters.scope != MeasurementScope::Database {
        return None;
    }
    match sequence.low_headroom()? {
        LowSequenceHeadroom::FewSteps(steps) => Some(steps),
        LowSequenceHeadroom::SmallFraction(_) => None,
    }
}

#[cfg(test)]
mod tests;
