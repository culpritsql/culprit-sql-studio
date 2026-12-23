//! Bound input for checks with a retained Core entry.

use crate::SnapshotDraft as Snapshot;
use culprit_model::{SectionProvenance, UtcInstant};

pub(crate) struct Bound<T> {
    origin: SectionProvenance,
    value: T,
}

impl<T> Bound<T> {
    /// Build only at the retained-snapshot adapter, after the source has been validated.
    pub(crate) fn from_snapshot(source: &Snapshot, value: T) -> culprit_model::Result<Self> {
        Ok(Self {
            origin: SectionProvenance {
                engine: source.server.engine.clone(),
                scan_id: Some(source.id.clone()),
                database: source.identity.clone(),
                taken_at: UtcInstant::parse(source.taken_at.as_str())?,
            },
            value,
        })
    }

    pub(crate) fn into_contribution(self) -> culprit_check_kit::Contributed<T> {
        culprit_check_kit::Contributed::new(self.origin, self.value)
    }
}
