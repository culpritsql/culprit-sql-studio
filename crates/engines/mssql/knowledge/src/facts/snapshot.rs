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
