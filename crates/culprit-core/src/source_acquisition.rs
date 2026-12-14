//! Sanitized acquisition history never authorizes a native read.

use crate::reports::source_overhead_report::NativeSummary;
use culprit_protocol::source_overhead;
pub use source_overhead::{MAX_RECORDED_SOURCE_ACQUISITIONS, SourceAcquisitionSeal};

pub type CapturedSourceAcquisition = source_overhead::CapturedSourceAcquisition<NativeSummary>;
pub type RecordedSourceAcquisition = source_overhead::RecordedSourceAcquisition<NativeSummary>;
pub type HistoricalSourceOverhead = source_overhead::HistoricalSourceOverhead<NativeSummary>;

#[cfg(test)]
mod tests;
