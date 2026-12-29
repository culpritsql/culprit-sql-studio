//! Bind the generic capture controller to the native manifest and outbox reservation.
#[cfg(test)]
pub(crate) use culprit_collector::capture::SOURCE_SHUTDOWN_TIMEOUT;
#[cfg(test)]
pub(crate) use culprit_collector::capture::collect_prepared;
pub use culprit_collector::capture::{
    Admits, CollectionAdmissionWindow, ReadAdmission, ReadStage, SOURCE_ADMISSION_START_WINDOW, time_is_over,
};
pub use culprit_collector::capture::{CaptureAdmission, CaptureReservation, SourceFactory};
#[cfg(any(test, feature = "test-support"))]
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::CollectionManifest;

pub type CaptureResult = culprit_protocol::CaptureArtifact<CollectionManifest>;

pub use culprit_collector::capture::{collect, collect_diagnosed, collect_once};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_capture_admission() -> std::sync::Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
    culprit_admission::durable_fs::skip_the_disk();
    std::sync::Arc::new(culprit_portable_roster::builtin_roster())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod writer_tests;
