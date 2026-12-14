//! Bind the provider observer to the installed native read authority.
use culprit_core::telemetry::{NativeSessionReadWork, NativeSessionSummary};
pub use culprit_core::{ProviderAcquisitionSummary, ProviderReaderSummary};
use culprit_read::provider_observation as observation;

pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
pub type ProviderReaderObservation = observation::ProviderReaderObservation<NativeSessionReadWork>;
pub type ProviderReaderObserver = observation::ProviderReaderObserver<NativeSessionReadWork>;
pub type ProviderFactoryObservation = observation::ProviderFactoryObservation<NativeSessionReadWork>;
pub type ProviderOperationObservation = observation::ProviderOperationObservation<NativeSessionReadWork>;
pub type ProviderCall<T> = observation::ProviderCall<T, NativeSessionSummary>;
pub type ProviderAttempt<T> = observation::ProviderAttempt<T, NativeSessionSummary>;

#[cfg(test)]
mod recorder_tests;
#[cfg(test)]
mod tests;
