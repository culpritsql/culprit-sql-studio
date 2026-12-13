//! Re-exports pure historical capture analysis from `culprit-synthesis` alongside workspace integration tests.
pub use culprit_core::retained_synthesis::collected_evidence::*;

#[cfg(test)]
use {
    culprit_core::{SnapshotDraft as Snapshot, collected_analysis::*},
    culprit_model::error_detail::DeliveryProblem,
};

#[cfg(test)]
#[path = "collected_evidence/advice_tests.rs"]
mod advice_tests;

#[cfg(test)]
#[path = "collected_evidence/retention_tests.rs"]
mod retention_tests;

#[cfg(test)]
pub(crate) use retention_tests::fixture::Fixture as RetainedEvidenceFixture;
