//! Bind the generic capture controller to the native manifest and outbox reservation.
pub(crate) use culprit_collector::capture::SOURCE_SHUTDOWN_TIMEOUT;
#[cfg(test)]
pub(crate) use culprit_collector::capture::collect_prepared;
pub use culprit_collector::capture::{CaptureAdmission, CaptureReservation, SourceFactory};
pub use culprit_collector::capture::{CollectionAdmissionWindow, SOURCE_ADMISSION_START_WINDOW};
#[cfg(any(test, feature = "test-support"))]
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::CollectionManifest;
use culprit_model::Result;
use culprit_protocol::SourceShutdown;

pub type CaptureResult = culprit_protocol::CaptureArtifact<CollectionManifest>;

pub use culprit_collector::capture::{collect, collect_diagnosed, collect_once};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_capture_admission() -> std::sync::Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
    std::sync::Arc::new(culprit_portable_roster::builtin_roster())
}

#[async_trait::async_trait]
impl CaptureReservation for crate::outbox::CaptureLease<'_> {
    fn binding_seal(&self) -> Option<culprit_collector::capture_binding::SavedBindingSeal> {
        crate::outbox::CaptureLease::binding_seal(self)
    }
    async fn source_started(&mut self) -> Result<()> {
        crate::outbox::CaptureLease::source_started(self).await
    }
    async fn source_closed(&mut self, shutdown: SourceShutdown) -> Result<()> {
        crate::outbox::CaptureLease::source_closed(self, shutdown).await
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod writer_tests;
