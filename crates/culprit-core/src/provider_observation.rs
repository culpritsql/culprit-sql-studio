//! Bind the provider observer to the installed native read authority.
use crate::telemetry::{NativeSessionReadWork, NativeSessionSummary};
use culprit_protocol::provider_observation as evidence;
use culprit_read::provider_observation as observation;

pub type ProviderReaderSummary = evidence::ProviderReaderSummary<NativeSessionSummary>;
pub type ProviderAcquisitionSummary = evidence::ProviderAcquisitionSummary<NativeSessionSummary>;
pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
pub type ProviderReaderObservation = observation::ProviderReaderObservation<NativeSessionReadWork>;
pub type ProviderReaderObserver = observation::ProviderReaderObserver<NativeSessionReadWork>;
pub type ProviderFactoryObservation = observation::ProviderFactoryObservation<NativeSessionReadWork>;
pub type ProviderOperationObservation = observation::ProviderOperationObservation<NativeSessionReadWork>;
pub type ProviderCall<T> = observation::ProviderCall<T, NativeSessionSummary>;
pub type ProviderAttempt<T> = observation::ProviderAttempt<T, NativeSessionSummary>;

#[cfg(test)]
mod tests;
