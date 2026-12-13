//! Bind the provider observer to the installed native read authority.
use crate::telemetry::NativeSessionReadWork;
use culprit_protocol::{provider_observation as evidence, read_metrics::NativeWork};
use culprit_read::provider_observation as observation;

type SessionSummary = <NativeSessionReadWork as NativeWork>::Summary;

pub type ProviderReaderSummary = evidence::ProviderReaderSummary<SessionSummary>;
pub type ProviderAcquisitionSummary = evidence::ProviderAcquisitionSummary<SessionSummary>;
pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
pub type ProviderReaderObservation = observation::ProviderReaderObservation<NativeSessionReadWork>;
pub type ProviderReaderObserver = observation::ProviderReaderObserver<NativeSessionReadWork>;
pub type ProviderFactoryObservation = observation::ProviderFactoryObservation<NativeSessionReadWork>;
pub type ProviderOperationObservation = observation::ProviderOperationObservation<NativeSessionReadWork>;
pub type ProviderCall<T> = observation::ProviderCall<T, SessionSummary>;
pub type ProviderAttempt<T> = observation::ProviderAttempt<T, SessionSummary>;

#[cfg(test)]
mod tests;
