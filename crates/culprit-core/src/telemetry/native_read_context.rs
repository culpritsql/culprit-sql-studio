//! Interpret the acquisition header before constructing its portable read context.
use super::{CollectionDescription, Result, SourceObservation};
use culprit_protocol::NativeReadContext;

impl CollectionDescription {
    /// Native Activity header bounds and source ownership only. The caller authenticates the original capture
    /// and its rows independently; this does not grant native admission or a request generation.
    pub fn activity_read_context(&self) -> Result<NativeReadContext> {
        culprit_protocol::ActivitySnapshotDescription::read_context(self)
    }

    pub fn snapshot_read_context(&self) -> Result<NativeReadContext> {
        SourceObservation::snapshot_read_context(self)
    }
}

#[cfg(test)]
pub(super) mod tests;
