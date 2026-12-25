//! Bind the provider observer to the installed native read authority.
use culprit_core::telemetry::{NativeSessionReadWork, NativeSessionSummary};
pub use culprit_core::{ProviderAcquisitionSummary, ProviderReaderSummary};
pub use culprit_provider_contract::{ProviderReadContext, ProviderReadObservation};
use culprit_read::provider_observation as observation;

pub type ProviderOperationObservation = observation::ProviderOperationObservation<NativeSessionReadWork>;
pub type ProviderCall<T> = observation::ProviderCall<T, NativeSessionSummary>;
pub type ProviderAttempt<T> = observation::ProviderAttempt<T, NativeSessionSummary>;

#[cfg(test)]
mod recorder_tests;
#[cfg(test)]
mod tests;
