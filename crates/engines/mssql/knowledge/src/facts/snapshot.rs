//! The host lends the original observation identity and validates its envelope.
//! Each native snapshot separately checks which samples it may contain.
use culprit_protocol::ObservedSample;
use std::collections::BTreeSet;

pub trait SnapshotSample {
    type NativeFact;

    /// A native sample and its envelope must always come from the same observation.
    fn native_fact(&self) -> Option<&Self::NativeFact>;
    fn sample_identity(&self) -> ObservedSample<'_>;
    fn is_valid(&self) -> bool;
}

pub(crate) fn original_rows<'a, Row: SnapshotSample + 'a>(
    source: &str,
    rows: impl IntoIterator<Item = &'a Row>,
    mut accepts: impl FnMut(&Row) -> bool,
) -> bool {
    let mut keys = BTreeSet::new();
    culprit_model::ids::valid_evidence_key(source)
        && rows.into_iter().all(|row| {
            let sample = row.sample_identity();
            sample.source.as_str() == source && row.is_valid() && keys.insert(sample.key) && accepts(row)
        })
}

/// Refuse appending a second memory-clerk population when either a captured singleton or inline clerk samples exist.
pub fn require_unpopulated_memory_clerks(
    has_singleton: bool,
    resource_counters: Option<&[culprit_model::native_counters::NativeCounterSet]>,
) -> culprit_model::Result<()> {
    let has_inline_clerks =
        resource_counters.unwrap_or_default().iter().any(crate::resources::memory_clerks::memory_clerk_candidate);
    if has_singleton || has_inline_clerks {
        return Err(culprit_model::error_detail::DeliveryProblem::Conflict.error());
    }
    Ok(())
}

/// Whether a snapshot carries any original inputs or coverage outcomes for the instance-resources section.
pub fn has_instance_resource_sources(
    has_cpu_originals: bool,
    has_instance_resources: bool,
    sources: &[culprit_model::SourceOutcome],
) -> bool {
    has_cpu_originals
        || has_instance_resources
        || sources.iter().any(|source| {
            source.source == crate::resources::instance::INSTANCE_RESOURCES_SOURCE
                || source.source == crate::read_sources::resources::SCHEDULERS.id
        })
}

pub fn change_capture_has_originals(cdc_count: usize, change_feed_count: usize) -> bool {
    cdc_count > 0 || change_feed_count > 0
}
