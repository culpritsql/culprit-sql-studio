//! Transport acknowledgement is a hint; publication requires exact distinct row membership and valid projections.
pub use super::verification::{VerifiedRange, verify};
use async_trait::async_trait;
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::range::RangeDomain;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use serde::{Deserialize, Serialize};

pub use culprit_evidence::analytical::write_store::{DeliveryAttempt, Submission};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Publication {
    pub range_id: String,
    pub manifest_digest: String,
}
/// A destination has read back the exact committed completion record. This is a recovery capability,
/// not a guarantee about future retention or mutations at the destination.
#[derive(Clone)]
pub struct PublishedRange {
    store_id: String,
    receipt: Publication,
}
impl PublishedRange {
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    pub fn receipt(&self) -> &Publication {
        &self.receipt
    }
}
pub async fn read_publication<D: RangeDomain>(
    sink: &dyn TelemetrySink<D>,
    range: &CommittedRange<D>,
) -> Result<PublishedRange> {
    let publication =
        Publication { range_id: range.manifest().range_id.clone(), manifest_digest: range.manifest_digest().into() };
    if !sink.publication_visible(&publication, range).await? {
        return Err(locate_error!(DeliveryProblem::NotReady.error()));
    }
    Ok(PublishedRange { store_id: range.store_id().to_owned(), receipt: publication })
}
#[derive(Clone, Debug)]
pub enum DeliveryUpdate {
    Retry { range_id: String },
    Quarantine { range_id: String },
    Reconcile { range_id: String },
}
pub struct DeliveryUpdates {
    pub updates: Vec<DeliveryUpdate>,
    pub next_cursor: String,
    pub expired: bool,
}
#[async_trait]
pub trait TelemetrySink<D: RangeDomain>: Send + Sync {
    async fn validate_contract(&self, contract: &Contract) -> Result<()>;
    async fn dispatch(
        &self,
        range: &CommittedRange<D>,
        attempt: &DeliveryAttempt,
        batch_id: &str,
    ) -> Result<Submission>;
    async fn receipts(&self, range: &CommittedRange<D>, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage>;
    async fn publish(&self, range: &VerifiedRange<D>, attempt: &DeliveryAttempt) -> Result<Publication>;
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange<D>) -> Result<bool>;
    async fn poll_updates(&self, cursor: Option<&str>, limit: u32) -> Result<DeliveryUpdates>;
}
/// Explicit whole-range convenience. Background workers checkpoint each batch between bounded operations.
pub async fn dispatch_range<D: RangeDomain>(
    sink: &dyn TelemetrySink<D>,
    range: &CommittedRange<D>,
    attempt: &DeliveryAttempt,
) -> Result<Submission> {
    let mut unknown = false;
    for batch in range.manifest().batches.iter().filter(|batch| batch.delivery_required) {
        match sink.dispatch(range, attempt, &batch.batch_id).await? {
            Submission::Rejected => return Ok(Submission::Rejected),
            Submission::Unknown => unknown = true,
            Submission::Accepted => (),
        }
    }
    Ok(if unknown { Submission::Unknown } else { Submission::Accepted })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationBudget {
    pub page_rows: u32,
    pub max_pages: u32,
    pub max_physical_rows: u32,
}
impl Default for VerificationBudget {
    fn default() -> Self {
        // Large native ranges may need smaller pages to stay within a destination's byte budget.
        Self { page_rows: 1000, max_pages: 2048, max_physical_rows: 200_000 }
    }
}
