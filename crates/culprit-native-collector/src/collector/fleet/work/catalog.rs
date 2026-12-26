//! A catalog that doesn't fit into one capture is read in parts. Each capture goes on behind the last row of the one
//! before, and after the last part the next one starts at the beginning again.
use culprit_core::telemetry::CollectionManifest;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::CollectionStatus;
use serde::{Deserialize, Serialize};

/// A part that can't be read twice in a row is given up, so that the rest of the catalog doesn't stay unread behind it.
const FAILURES_BEFORE_THE_BEGINNING: u8 = 2;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::collector::fleet) struct CatalogPosition {
    /// The last row that a capture has.
    pub(in crate::collector::fleet) after: Vec<i32>,
    /// How many captures in a row failed from here.
    pub(in crate::collector::fleet) failures: u8,
}

impl CatalogPosition {
    pub(super) fn following(manifest: &CollectionManifest) -> Option<Self> {
        let snapshot = manifest.description.as_ref()?.observation.snapshot()?;
        let part = snapshot.sources.iter().find_map(|source| source.part.as_ref())?;
        Some(Self { after: part.through.clone()?, failures: 0 })
    }

    /// Where to go on after a capture that failed from here.
    pub(super) fn after_failure(mut self, status: &CollectionStatus) -> Option<Self> {
        let CollectionStatus::Incomplete(stop) = status else { return Some(self) };
        // These say nothing about the rows.
        if !matches!(
            stop,
            CollectionStop::Cancelled
                | CollectionStop::AdmissionExpired
                | CollectionStop::Pressure
                | CollectionStop::PressureUnavailable
                | CollectionStop::SourceNotReady
                | CollectionStop::ClockMovedBack
                | CollectionStop::SourceUnavailable
                | CollectionStop::DatabaseUnavailable
                | CollectionStop::NoConnection
        ) {
            self.failures += 1;
        }
        (self.failures < FAILURES_BEFORE_THE_BEGINNING).then_some(self)
    }
}
