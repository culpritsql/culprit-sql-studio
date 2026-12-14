//! Curated serialized summaries of provider read observations.
use crate::telemetry::NativeSessionSummary;
use culprit_protocol::provider_observation as evidence;

pub type ProviderReaderSummary = evidence::ProviderReaderSummary<NativeSessionSummary>;
pub type ProviderAcquisitionSummary = evidence::ProviderAcquisitionSummary<NativeSessionSummary>;
