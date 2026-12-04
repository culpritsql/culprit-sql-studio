use async_trait::async_trait;
use culprit_model::Result;

use crate::CollectionStop;

/// Confirmed native settlement determines whether provisional results may leave the session.
#[must_use = "SourceShutdown must be verified before returning provisional database evidence"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceShutdown {
    Quiescent,
    Unconfirmed,
}

/// Unconfirmed shutdown takes precedence over both a provisional success and a provisional failure.
pub fn confirm_shutdown<T>(shutdown: SourceShutdown, result: Result<T>) -> Result<T> {
    if shutdown == SourceShutdown::Unconfirmed { Err(CollectionStop::CancellationUnconfirmed.error()) } else { result }
}

#[async_trait]
pub trait SettledSession: Send {
    /// A generation identifies a live owner only when the adapter knows it.
    fn generation(&self) -> Option<u64> {
        None
    }

    async fn settle_session(&mut self) -> SourceShutdown;

    async fn finish<T: Send>(mut self, result: Result<T>) -> Result<T>
    where
        Self: Sized,
    {
        confirm_shutdown(self.settle_session().await, result)
    }
}
