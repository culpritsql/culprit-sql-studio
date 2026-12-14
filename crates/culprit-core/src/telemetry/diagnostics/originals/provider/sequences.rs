//! Exact capacity incidents share the scan policy and require a database-scoped, identity-bound native row.
#[cfg(test)]
use super::MeasurementScope;
use culprit_model::catalog::NativeCatalogCounters;
use culprit_model::resources::SequenceCapacity;

pub(super) fn capacity_steps(
    row: &crate::Observation,
    point: &NativeCatalogCounters,
    sequence: &SequenceCapacity,
) -> Option<u16> {
    culprit_model::resources::capacity_steps(&row.key, point, sequence)
}

#[cfg(test)]
mod tests;
