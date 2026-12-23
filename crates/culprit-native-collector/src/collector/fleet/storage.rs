//! Capture ownership and exact committed-range receipts, independent of provider connections.
use crate::collector::{delivery::recovery::RecoveryStore, outbox::Outbox};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{CapturedRange, RangeDomain};

pub(super) struct CaptureStorage<'a, D: RangeDomain> {
    pub outbox: &'a mut Outbox,
    pub recovery: Option<&'a dyn RecoveryStore<D>>,
}
impl<'a, D: RangeDomain> CaptureStorage<'a, D> {
    pub fn local(outbox: &'a mut Outbox) -> Self {
        Self { outbox, recovery: None }
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(expected) = self.outbox.recovery_store_id()
            && self.recovery.is_none_or(|store| store.id() != expected)
        {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(())
    }
    pub async fn captured(&self, range: &CapturedRange) -> Result<bool> {
        if self.outbox.captured_range(range).await?.is_some() {
            return Ok(true);
        }
        match self.recovery {
            Some(store) => Ok(store.captured_range(range).await?.is_some()),
            None => Ok(false),
        }
    }
}
