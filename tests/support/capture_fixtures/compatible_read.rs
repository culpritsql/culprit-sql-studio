//! A native compatibility fixture must read its declared sources successfully.
use culprit_core::telemetry::{CollectionDescription, ReadWorkMetrics, SourceObservation};
use culprit_model::error::Error;
use culprit_model::{coverage::SourceState, error::Result};

pub fn require_successful_reads(metrics: &ReadWorkMetrics) -> Result<()> {
    if metrics.templates.iter().any(|template| template.failures != 0) {
        return Err(Error::invalid("owned native compatibility capture included a failed source read"));
    }
    Ok(())
}

pub fn require_readable_source(source: &CollectionDescription) -> Result<()> {
    let coverage = match &source.observation {
        SourceObservation::Activity { snapshot: activity, header: None, scope: None } => {
            std::slice::from_ref(&activity.coverage)
        }
        observation => observation
            .snapshot()
            .map(|snapshot| snapshot.sources.as_slice())
            .ok_or_else(|| Error::invalid("owned native compatibility capture omitted its declared source coverage"))?,
    };
    if coverage.is_empty()
        || coverage.iter().any(|source| {
            matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable)
                || source.error_code.is_some()
                || source.stopped.is_some()
        })
    {
        return Err(Error::invalid("owned native compatibility capture did not read its declared source successfully"));
    }
    Ok(())
}
