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

pub(crate) trait OutboxExtensions: Send {
    fn check_host_ready(&self, conn: &JournalRead<'_>, request: &CollectionRequest) -> Result<()>;
    fn verify_reservation_prerequisites(&mut self, store: &mut CaptureStore, request: &CollectionRequest)
    -> Result<()>;
    fn verify_before_commit(&mut self, store: &mut CaptureStore, validated: &ValidatedCapture) -> ValidationResult<()>;
    fn on_capture_committed(&self, tx: &CaptureTx<'_>, capture: &Capture, validated: &ValidatedCapture) -> Result<()>;
    fn on_capture_archived(&self, tx: &CaptureTx<'_>, capture: &Capture) -> Result<()>;
    fn on_capture_evicting(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()>;
    fn on_before_remove(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()>;
    /// Whatever a complete capture leaves behind goes with a quarantined one, as if both turns had come.
    fn on_capture_discarded(&self, tx: &CaptureTx<'_>, capture: &Capture) -> Result<()> {
        self.on_capture_archived(tx, capture)?;
        self.on_before_remove(tx, &capture.identity.observation_id)
    }
    fn on_after_remove(&self, tx: &CaptureTx<'_>) -> Result<()>;
    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases>;
    fn synthesis_registered(&self) -> bool;
    fn set_synthesis_registered(&mut self, registered: bool);
}
