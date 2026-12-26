//! Capture authority and its absolute start, work and settlement windows.
use culprit_model::{
    Error, Result, error::ErrorDiagnostic, error_detail::CollectionStop, limits::STOP_CONFIRMATION_TIMEOUT,
    locate_error,
};
use culprit_protocol::{CollectionBudget, lost_read::SessionJournal};
use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};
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

/// What a read has behind it. The times between them show where a late one lost its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadStage {
    /// Its admission is saved.
    Admitted,
    /// It sends its first statement.
    Dispatched,
    /// Its source is closed.
    Ended,
}

/// Who decides about a read that is ready to start.
#[async_trait::async_trait]
pub trait Admits: Send + Sync {
    /// Whether the read may still start. Nothing is written for this, and nobody is asked who could take long.
    fn recheck(&self) -> Result<()>;
    /// Saves that the read may be running from now on.
    async fn save(&self) -> Result<()>;
    fn reached(&self, _: ReadStage) {}
}

/// The admission of one read. It's asked for just before the start, so that preparing the read can take as long as it
/// needs. The window protects what was checked from getting old. A write to the collector's own disk can take longer
/// than the window, so everything is checked again after such a write, and the window begins again.
pub struct ReadAdmission<'a> {
    admits: Option<&'a dyn Admits>,
    window: Mutex<Option<CollectionAdmissionWindow>>,
}
impl<'a> ReadAdmission<'a> {
    pub fn asked_of(admits: &'a dyn Admits) -> Self {
        Self { admits: Some(admits), window: Mutex::default() }
    }
    /// For a read that was admitted before. Nobody can check it again, so its window stays as it is.
    pub fn granted(window: CollectionAdmissionWindow) -> Self {
        Self { admits: None, window: Mutex::new(Some(window)) }
    }
    pub async fn admit(&self, budget: &CollectionBudget) -> Result<CollectionAdmissionWindow> {
        let Some(admits) = self.admits else { return self.window() };
        admits.recheck()?;
        admits.save().await?;
        self.reached(ReadStage::Admitted);
        self.open(admits, budget)
    }
    pub fn reached(&self, stage: ReadStage) {
        if let Some(admits) = self.admits {
            admits.reached(stage);
        }
    }
    /// After a write to the collector's own disk, and before anything else is done for the read.
    pub fn renew(&self, budget: &CollectionBudget) -> Result<CollectionAdmissionWindow> {
        let window = self.window()?;
        match self.admits {
            Some(admits) => self.open(admits, budget),
            None => Ok(window),
        }
    }
    fn open(&self, admits: &dyn Admits, budget: &CollectionBudget) -> Result<CollectionAdmissionWindow> {
        let window = admits.recheck().and_then(|()| CollectionAdmissionWindow::new(Instant::now(), budget));
        *self.window.lock().unwrap_or_else(PoisonError::into_inner) = window.as_ref().ok().copied();
        window
    }
    /// The window, unless the read wasn't admitted or has lost its admission.
    pub fn window(&self) -> Result<CollectionAdmissionWindow> {
        let window = *self.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.ok_or_else(|| locate_error!(CollectionStop::AdmissionExpired.error()))
    }
}

/// Waits until the time of a read is over. What it waited for its own record in the meantime comes on top.
pub async fn time_is_over(deadline: Instant, record: Option<&dyn SessionJournal>) {
    let waited = || record.map_or(Duration::ZERO, SessionJournal::waited);
    let before = waited();
    loop {
        let deadline = deadline + waited().saturating_sub(before);
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// When a read has to start, to finish and to settle. Signing in uses up the time to start.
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
            return Err(locate_error!(CollectionStop::AdmissionExpired.error()));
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

#[cfg(test)]
mod tests;
