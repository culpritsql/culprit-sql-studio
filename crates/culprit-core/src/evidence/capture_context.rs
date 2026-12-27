//! Native binding of the fixed publication context.
use crate::telemetry::{CollectionDescription, DiagnosticScope, NativeDataset, SnapshotDataset, publication};
use culprit_evidence::analytical::publication::CaptureContext;
use culprit_evidence::analytical::{publication::PublishedSource, schema::cell};
use culprit_model::{Result, SourceContinuity};
use culprit_protocol::{SourcePartition, source_observation::SourceObservationEnvelope};

impl PublishedSource for CollectionDescription {
    type NativeDataset = NativeDataset;
    type DiagnosticScope = DiagnosticScope;

    fn observation_envelope(&self) -> SourceObservationEnvelope<'_, SnapshotDataset, DiagnosticScope> {
        self.observation.envelope()
    }

    fn source_name(&self) -> &str {
        &self.source
    }

    fn continuity(&self) -> &SourceContinuity {
        &self.continuity
    }

    fn partition(&self) -> &SourcePartition {
        &self.partition
    }
}

pub fn capture_context(manifest: &super::RangeManifest, manifest_digest: &str) -> Result<CaptureContext> {
    culprit_evidence::analytical::publication::capture_context(manifest, manifest_digest, |investigation| {
        cell(&publication::lineage(investigation)?)
    })
}
