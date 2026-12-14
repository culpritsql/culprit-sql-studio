//! Bind portable source accounting to the metrics recorded by this host.
use crate::telemetry::NativeSessionReadWork;
use culprit_protocol::source_overhead;

pub(crate) type NativeSummary = <NativeSessionReadWork as culprit_protocol::read_metrics::NativeWork>::Summary;

pub type SourceOverheadEvidence =
    source_overhead::SourceOverheadEvidence<crate::telemetry::CollectionDescription, NativeSessionReadWork>;
pub type SourceOverheadCaptureSummary = source_overhead::SourceOverheadCaptureSummary<NativeSummary>;
pub type SourceOverheadReport = source_overhead::SourceOverheadReport<NativeSummary>;
pub type CollectedSourceOverheadAnalysis = source_overhead::CollectedSourceOverheadAnalysis<NativeSummary>;
