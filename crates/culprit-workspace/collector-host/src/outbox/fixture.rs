//! The smallest source owner. With it the host's own rules are tested here, without a database's request types.
use super::repository::*;
use culprit_model::{CaptureIdentity, Result};
use culprit_protocol::{OutboxLimits, SnapshotStreams, TelemetryCollection, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct FixtureDataset;
impl SnapshotStreams for FixtureDataset {
    fn snapshot_streams(&self) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }
}
pub(crate) struct FixtureCaptures;
impl CaptureDomain for FixtureCaptures {
    /// The request is its own byte budget.
    type Request = u32;
    type Dataset = FixtureDataset;
    fn collection(_: &u32) -> TelemetryCollection<FixtureDataset> {
        TelemetryCollection::Snapshot(FixtureDataset)
    }
    fn byte_budget(request: &u32) -> u32 {
        *request
    }
}
pub(crate) const REQUEST: u32 = 1024 * 1024;
pub(crate) fn journal(root: &Path, max_bytes: u64) -> CaptureJournal<FixtureCaptures> {
    let limits = OutboxLimits { max_bytes, max_captures: 2 };
    CaptureJournal::create(&root.join("journal.sqlite3"), &"a".repeat(32), limits).unwrap()
}
pub(crate) fn reserve(
    journal: &mut CaptureJournal<FixtureCaptures>,
    enroll: impl FnOnce(&CaptureTx<'_>, &CaptureIdentity) -> Result<()>,
) -> Result<CaptureRecord<FixtureCaptures>> {
    journal.commit_reservation("fixture", &REQUEST, None, None, |_, _, _| Ok(()), enroll).map(|(capture, _)| capture)
}
