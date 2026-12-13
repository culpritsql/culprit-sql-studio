//! Native source qualification for the protocol's range framework.
use super::{CollectionDescription, DiagnosticInvestigationLineage, ReadWorkMetrics, Result};
use culprit_protocol::StreamAdvance;
use culprit_protocol::{CollectionTarget, TelemetryStream};

#[derive(Clone, Debug, PartialEq)]
pub struct NativeRange;

impl culprit_protocol::RangeDomain for NativeRange {
    type Source = CollectionDescription;
    type Investigation = DiagnosticInvestigationLineage;
    type ReadMetrics = ReadWorkMetrics;

    fn streams(source: &CollectionDescription) -> &[TelemetryStream] {
        source.observation.collection().streams()
    }

    fn source_is_complete(source: &CollectionDescription) -> bool {
        source.observation.covers_request() && source.partition_is_consistent()
    }

    fn target(source: &CollectionDescription) -> Option<&CollectionTarget> {
        Some(&source.target)
    }

    fn logical_source_id(source: &CollectionDescription) -> Result<String> {
        source.logical_source_id()
    }

    fn captured_range(source: &CollectionDescription) -> Result<culprit_protocol::CapturedRange> {
        source.captured_range()
    }

    fn read_work_is_settled(metrics: &ReadWorkMetrics) -> bool {
        metrics.is_valid() && !metrics.has_unconfirmed_work()
    }

    fn file_feed_advance(source: &CollectionDescription) -> Result<Option<StreamAdvance>> {
        source.observation.file_feed_range().map(StreamAdvance::from_file_range).transpose()
    }

    fn validate_investigation(source: &CollectionDescription, owner: &DiagnosticInvestigationLineage) -> Result<()> {
        owner.validate_retained_result(source)
    }
}
