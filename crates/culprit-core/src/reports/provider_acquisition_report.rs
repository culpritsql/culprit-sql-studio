//! Bind provider attempts to the native summary and report emitted by this host.
use crate::telemetry::NativeSessionSummary;
use culprit_protocol::provider_observation;

pub type RecordedProviderAcquisition = provider_observation::RecordedProviderAcquisition<NativeSessionSummary>;
pub type ProviderAcquisitionReport = provider_observation::ProviderAcquisitionReport<NativeSessionSummary>;
pub type ObservedProbeAttempt = provider_observation::ObservedProbeAttempt<NativeSessionSummary>;
pub type ObservedScanAttempt = provider_observation::ObservedScanAttempt<crate::Report, NativeSessionSummary>;
