//! One probe or scan, including the original result, its settlement and publication decision.
use culprit_model::{
    Error, Result,
    error_detail::{CollectionStop, DeliveryProblem},
};
use culprit_protocol::provider_observation::{ProviderAcquisitionSummary, ProviderReadDisposition};

#[cfg(any(test, feature = "test-support"))]
mod no_session;
mod runtime;
#[cfg(any(test, feature = "test-support"))]
pub use no_session::NoSession;
pub use runtime::{
    ProviderFactoryObservation, ProviderOperationObservation, ProviderReadContext, ProviderReadObservation,
    ProviderReaderObservation, ProviderReaderObserver,
};

/// The original operation, native finalization, and the acquisition record the caller can publish.
pub type ProviderOutcomeParts<T, Acquisition> = (Option<Result<T>>, Result<()>, Acquisition);

/// A completed existing SourceOperation, carried through the caller's ordinary cancellable Result envelope.
/// Its fields stay opaque so a successful provider value cannot bypass a failed native finalization.
pub struct ProviderCall<T, Summary> {
    original: Option<Result<T>>,
    finalization: Result<()>,
    publication_error: Option<Box<Error>>,
    acquisition: Option<Box<ProviderAcquisitionSummary<Summary>>>,
}
impl<T, Summary> ProviderCall<T, Summary> {
    pub fn completed(
        original: Result<T>,
        finalization: Result<()>,
        acquisition: Option<ProviderAcquisitionSummary<Summary>>,
    ) -> Self {
        Self { original: Some(original), finalization, publication_error: None, acquisition: acquisition.map(Box::new) }
    }
    /// Native acquisition succeeded, but failed finalization forbids creating or publishing its derived output.
    /// The failure remains finalization-only; no synthetic original error is created.
    pub fn unmaterialized_after_finalization(
        error: Error,
        acquisition: Option<ProviderAcquisitionSummary<Summary>>,
    ) -> Self {
        Self {
            original: None,
            finalization: Err(error),
            publication_error: None,
            acquisition: acquisition.map(Box::new),
        }
    }
    /// Transform only a materialized successful value, retaining an absent output and every failure unchanged.
    pub fn map<U>(self, transform: impl FnOnce(T) -> U) -> ProviderCall<U, Summary> {
        ProviderCall {
            original: self.original.map(|original| original.map(transform)),
            finalization: self.finalization,
            publication_error: self.publication_error,
            acquisition: self.acquisition,
        }
    }
    /// Keep a publication refusal independent of the provider result and settlement receipt.
    pub fn with_publication_check(mut self, checked: Result<()>) -> Self {
        if let Err(error) = checked {
            self.publication_error.get_or_insert_with(|| Box::new(error));
            self.original = None;
        }
        self
    }
    pub fn acquisition(&self) -> Option<&ProviderAcquisitionSummary<Summary>> {
        self.publication_error.is_none().then_some(self.acquisition.as_deref()).flatten()
    }
    pub fn into_parts(self) -> ProviderOutcomeParts<T, Option<ProviderAcquisitionSummary<Summary>>> {
        if let Some(error) = self.publication_error {
            return (Some(Err(*error)), Ok(()), None);
        }
        (self.original, self.finalization, self.acquisition.map(|value| *value))
    }
    pub fn into_result(self) -> Result<T> {
        self.into_settled()?
    }

    /// Outer failures carry no settlement proof. Only expose the original result
    /// (including an access refusal) after the owner has confirmed shutdown.
    pub fn into_settled(self) -> Result<Result<T>> {
        if let Some(error) = self.publication_error {
            return Err(*error);
        }
        let unconfirmed = self
            .acquisition
            .as_ref()
            .is_some_and(|summary| summary.native_disposition == ProviderReadDisposition::Unconfirmed)
            .then(|| CollectionStop::CancellationUnconfirmed.error());
        if let Some(error) = self.finalization.err().or(unconfirmed) {
            // The original failure ends here. Its diagnostic says why nobody could confirm the stop.
            return Err(match &self.original {
                Some(Err(first)) if CollectionStop::from_error(&error) == CollectionStop::CancellationUnconfirmed => {
                    error.with_diagnostic_from(first)
                }
                _ => error,
            });
        }
        self.original.ok_or_else(invalid)
    }
}
/// The original call error and actual gate/finalization error stay independent; neither gains metadata in detail.
pub struct ProviderAttempt<T, Summary> {
    original: Option<Result<T>>,
    finalization: Result<()>,
    publication_error: Option<Box<Error>>,
    acquisition: ProviderAcquisitionSummary<Summary>,
}
impl<T, Summary> ProviderAttempt<T, Summary> {
    pub fn original(&self) -> Option<&Result<T>> {
        self.publication_error.is_none().then_some(self.original.as_ref()).flatten()
    }
    pub fn original_failure(&self) -> Option<&Error> {
        self.original().and_then(|original| original.as_ref().err())
    }
    pub fn finalization(&self) -> Option<&Result<()>> {
        self.publication_error.is_none().then_some(&self.finalization)
    }
    pub fn acquisition(&self) -> Option<&ProviderAcquisitionSummary<Summary>> {
        self.publication_error.is_none().then_some(&self.acquisition)
    }
    pub fn into_parts(self) -> Result<ProviderOutcomeParts<T, ProviderAcquisitionSummary<Summary>>> {
        if let Some(error) = self.publication_error {
            return Err(*error);
        }
        Ok((self.original, self.finalization, self.acquisition))
    }
    pub fn into_result(self) -> Result<T> {
        if let Some(error) = self.publication_error {
            return Err(*error);
        }
        self.finalization?;
        if self.acquisition.native_disposition == ProviderReadDisposition::Unconfirmed {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        self.original.ok_or_else(invalid)?
    }
}
fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
