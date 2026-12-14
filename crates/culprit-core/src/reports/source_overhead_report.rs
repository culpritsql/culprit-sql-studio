//! Bind portable source accounting to the metrics recorded by this host.
use crate::telemetry::{NativeSessionReadWork, NativeSessionSummary};
use culprit_protocol::source_overhead;

pub type SourceOverheadEvidence =
    source_overhead::SourceOverheadEvidence<crate::telemetry::CollectionDescription, NativeSessionReadWork>;
pub type SourceOverheadCaptureSummary = source_overhead::SourceOverheadCaptureSummary<NativeSessionSummary>;
pub type SourceOverheadReport = source_overhead::SourceOverheadReport<NativeSessionSummary>;
pub type CollectedSourceOverheadAnalysis = source_overhead::CollectedSourceOverheadAnalysis<NativeSessionSummary>;
