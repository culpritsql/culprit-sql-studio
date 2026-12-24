//! Capture authority and its absolute start, work and settlement windows.
use culprit_model::{
    Error, Result, error::ErrorDiagnostic, error_detail::CollectionStop, limits::STOP_CONFIRMATION_TIMEOUT,
    locate_error,
};
use culprit_protocol::CollectionBudget;
use std::time::Duration;
use tokio::time::Instant;

/// How long a source may take to close once the collector shuts down.
pub const SOURCE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long it may take otherwise: the provider's wait for its server, and a second for the rows still arriving. A stop
/// that nobody confirmed holds the whole server, which costs far more than these seconds.
pub const SOURCE_SETTLEMENT_TIMEOUT: Duration = STOP_CONFIRMATION_TIMEOUT.saturating_add(Duration::from_secs(1));
pub const SOURCE_ADMISSION_START_WINDOW: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct CaptureStop {
    pub reason: CollectionStop,
    error: Box<Error>,
}

impl CaptureStop {
    pub fn from_error(error: Error) -> Self {
        Self::with_reason(CollectionStop::from_error(&error), error)
    }

    pub fn with_reason(reason: CollectionStop, error: Error) -> Self {
        let error = if error.diagnostic().and_then(ErrorDiagnostic::locator).is_some() {
            error
        } else {
            locate_error!(error, "capture.stream.source_error")
        };
        Self { reason, error: Box::new(error) }
    }

    pub fn diagnostic(&self) -> Option<&ErrorDiagnostic> {
        self.error.diagnostic()
    }

    pub fn into_error(self) -> Error {
        self.reason.error().with_diagnostic_from(&self.error)
    }
}

/// An already persisted fleet reservation. Slow storage/authentication cannot move its native work window.
#[derive(Clone, Copy, Debug)]
pub struct CollectionAdmissionWindow {
    start_before: Instant,
    finish_before: Instant,
    settle_before: Instant,
}
impl CollectionAdmissionWindow {
    pub fn new(admitted_at: Instant, budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        let start_before = admitted_at
            .checked_add(SOURCE_ADMISSION_START_WINDOW)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let finish_before = start_before
            .checked_add(Duration::from_millis(budget.total_timeout_ms.into()))
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let settle_before = finish_before
            .checked_add(SOURCE_SETTLEMENT_TIMEOUT)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        Ok(Self { start_before, finish_before, settle_before })
    }
    pub fn check_start(&self) -> Result<()> {
        if Instant::now() >= self.start_before {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok(())
    }
    pub fn start_before(&self) -> Instant {
        self.start_before
    }
    pub fn finish_before(&self) -> Instant {
        self.finish_before
    }
    pub fn settle_before(&self) -> Instant {
        self.settle_before
    }
}
