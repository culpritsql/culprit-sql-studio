//! Source-free read-only warehouse evidence composition, re-exported from `culprit-warehouse`.
pub use culprit_warehouse_replay::evidence::*;

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_core::Result;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_evidence::analytical::evidence::{EvidenceFamily, EvidenceReadBudget};
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_read::cancellation::CollectionCancellation;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use std::sync::Arc;

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
mod tests;
