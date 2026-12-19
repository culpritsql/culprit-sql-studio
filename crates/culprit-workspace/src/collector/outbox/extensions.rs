//! Dependency-inversion hooks so higher-layer domain stores participate in capture store transactions without cycles.
use super::{
    CaptureStore,
    artifacts::{ValidatedCapture, ValidationResult},
    qualification_types::QualificationLeases,
    repository::Capture,
};
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use culprit_core::telemetry::CollectionRequest;
use culprit_model::Result;
use culprit_protocol::OutboxLimits;

pub(crate) trait OutboxExtensions: Send {
    fn check_host_ready(&self, conn: &JournalRead<'_>, request: &CollectionRequest) -> Result<()>;
    fn reserve_allowance(
        &self,
        tx: &JournalRead<'_>,
        request: &CollectionRequest,
        count: u32,
        used: u64,
        charge: u64,
        limits: &OutboxLimits,
    ) -> Result<()>;
    fn verify_reservation_prerequisites(&mut self, store: &mut CaptureStore, request: &CollectionRequest)
    -> Result<()>;
    fn verify_before_commit(&mut self, store: &mut CaptureStore, validated: &ValidatedCapture) -> ValidationResult<()>;
    fn on_capture_committed(&self, tx: &CaptureTx<'_>, capture: &Capture, validated: &ValidatedCapture) -> Result<()>;
    fn on_capture_archived(&self, tx: &CaptureTx<'_>, capture: &Capture) -> Result<()>;
    fn on_capture_evicting(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()>;
    fn on_before_remove(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()>;
    fn on_after_remove(&self, tx: &CaptureTx<'_>) -> Result<()>;
    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases>;
    fn synthesis_registered(&self) -> bool;
    fn set_synthesis_registered(&mut self, registered: bool);
}

#[cfg(test)]
pub(super) struct NoopExtensions;

#[cfg(test)]
impl OutboxExtensions for NoopExtensions {
    fn check_host_ready(&self, _conn: &JournalRead<'_>, _request: &CollectionRequest) -> Result<()> {
        Ok(())
    }
    fn reserve_allowance(
        &self,
        _tx: &JournalRead<'_>,
        _request: &CollectionRequest,
        _count: u32,
        _used: u64,
        _charge: u64,
        _limits: &OutboxLimits,
    ) -> Result<()> {
        Ok(())
    }
    fn verify_reservation_prerequisites(
        &mut self,
        _store: &mut CaptureStore,
        _request: &CollectionRequest,
    ) -> Result<()> {
        Ok(())
    }
    fn verify_before_commit(
        &mut self,
        _store: &mut CaptureStore,
        _validated: &ValidatedCapture,
    ) -> ValidationResult<()> {
        Ok(())
    }
    fn on_capture_committed(
        &self,
        _tx: &CaptureTx<'_>,
        _capture: &Capture,
        _validated: &ValidatedCapture,
    ) -> Result<()> {
        Ok(())
    }
    fn on_capture_archived(&self, _tx: &CaptureTx<'_>, _capture: &Capture) -> Result<()> {
        Ok(())
    }
    fn on_capture_evicting(&self, _tx: &CaptureTx<'_>, _observation_id: &str) -> Result<()> {
        Ok(())
    }
    fn on_before_remove(&self, _tx: &CaptureTx<'_>, _observation_id: &str) -> Result<()> {
        Ok(())
    }
    fn on_after_remove(&self, _tx: &CaptureTx<'_>) -> Result<()> {
        Ok(())
    }
    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases> {
        None
    }
    fn synthesis_registered(&self) -> bool {
        false
    }
    fn set_synthesis_registered(&mut self, _registered: bool) {}
}
