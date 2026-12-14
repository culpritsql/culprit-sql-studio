//! Sanitized acquisition history never authorizes a native read.

use crate::telemetry::NativeSessionSummary;
use culprit_protocol::source_overhead;
pub use source_overhead::{MAX_RECORDED_SOURCE_ACQUISITIONS, SourceAcquisitionSeal};

pub type CapturedSourceAcquisition = source_overhead::CapturedSourceAcquisition<NativeSessionSummary>;
pub type RecordedSourceAcquisition = source_overhead::RecordedSourceAcquisition<NativeSessionSummary>;
pub type HistoricalSourceOverhead = source_overhead::HistoricalSourceOverhead<NativeSessionSummary>;

#[cfg(test)]
mod tests;
