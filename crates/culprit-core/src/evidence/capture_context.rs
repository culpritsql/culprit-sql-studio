//! Native binding of the fixed publication context.
use crate::telemetry::{CollectionDescription, publication};
use culprit_evidence::analytical::publication::CaptureContext;
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_model::{Result, SourceContinuity};

impl PublishedSource for CollectionDescription {
    fn source_name(&self) -> &str {
        &self.source
    }

    fn continuity(&self) -> &SourceContinuity {
        &self.continuity
    }
}

pub fn capture_context(manifest: &super::RangeManifest, manifest_digest: &str) -> Result<CaptureContext> {
    let mut context =
        culprit_evidence::analytical::publication::capture_context(manifest, manifest_digest, publication::lineage)?;
    publication::describe_capture(&manifest.source, &mut context.optional)?;
    Ok(context)
}
