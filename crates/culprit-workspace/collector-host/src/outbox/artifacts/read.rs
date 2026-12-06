//! Bounded provisional row retention for an independently verified Outbox read.
pub(crate) use culprit_collector::capture_read::MAX_CANONICAL_ROWS;

pub(crate) type CanonicalRows = culprit_collector::capture_read::CanonicalRows<culprit_core::telemetry::ExportedRecord>;
