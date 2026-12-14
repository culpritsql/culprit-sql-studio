//! Current normal acquisition metadata is distinct from captured historical sources and native authority.
use super::ProviderAcquisitionSummary;
use culprit_model::reports::provider_acquisition::{ProbeOutcome, ProviderReaderExplanation};
use culprit_model::{ServerInfo, error::Error};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RecordedProviderAcquisition<Summary> {
    Available { summary: Box<ProviderAcquisitionSummary<Summary>> },
    Unavailable { reason: culprit_model::i18n::Message },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ProviderAcquisitionReport<Summary> {
    Available {
        evidence: Box<ProviderAcquisitionSummary<Summary>>,
        title: String,
        summary: String,
        settlement: String,
        coverage: String,
        total_admissions: Option<String>,
        readers: Vec<ProviderReaderExplanation>,
        limitations: Vec<String>,
    },
    Unavailable {
        reason: String,
    },
}
#[derive(Serialize, TS, Clone, Debug)]
pub struct ObservedProbeAttempt<Summary> {
    pub outcome: ProbeOutcome,
    pub acquisition: ProviderAcquisitionReport<Summary>,
}

#[derive(Serialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ObservedScanAttempt<Report, Summary> {
    Complete {
        report: Box<Report>,
    },
    Failed {
        error: Error,
        acquisition: ProviderAcquisitionReport<Summary>,
    },
    NativeWorkUnconfirmed {
        original_failure: Option<Error>,
        error: Error,
        acquisition: ProviderAcquisitionReport<Summary>,
    },
    FinalizationFailed {
        original_failure: Option<Error>,
        error: Error,
        acquisition: ProviderAcquisitionReport<Summary>,
    },
}

impl<Summary> ObservedProbeAttempt<Summary> {
    pub fn require_connected(&self) -> culprit_model::error::Result<&ServerInfo> {
        match &self.outcome {
            ProbeOutcome::Connected { server } => Ok(server),
            ProbeOutcome::Failed { error } | ProbeOutcome::FinalizationFailed { error, .. } => Err(error.clone()),
            ProbeOutcome::NativeWorkUnconfirmed { error, .. } => Err(error.clone()),
        }
    }
}
