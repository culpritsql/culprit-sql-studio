//! Current normal acquisition metadata is distinct from captured historical sources and native authority.
use crate::ProviderAcquisitionSummary;
use culprit_model::reports::provider_acquisition::{ProbeOutcome, ProviderReaderExplanation};
use culprit_model::{ServerInfo, error::Error};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum RecordedProviderAcquisition {
    Available { summary: Box<ProviderAcquisitionSummary> },
    Unavailable { reason: culprit_model::i18n::Message },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum ProviderAcquisitionReport {
    Available {
        evidence: Box<ProviderAcquisitionSummary>,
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
#[ts(export)]
pub struct ObservedProbeAttempt {
    pub outcome: ProbeOutcome,
    pub acquisition: ProviderAcquisitionReport,
}

#[derive(Serialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum ObservedScanAttempt {
    Complete { report: Box<crate::Report> },
    Failed { error: Error, acquisition: ProviderAcquisitionReport },
    NativeWorkUnconfirmed { original_failure: Option<Error>, error: Error, acquisition: ProviderAcquisitionReport },
    FinalizationFailed { original_failure: Option<Error>, error: Error, acquisition: ProviderAcquisitionReport },
}

impl ObservedProbeAttempt {
    pub fn require_connected(&self) -> culprit_model::error::Result<&ServerInfo> {
        match &self.outcome {
            ProbeOutcome::Connected { server } => Ok(server),
            ProbeOutcome::Failed { error } | ProbeOutcome::FinalizationFailed { error, .. } => Err(error.clone()),
            ProbeOutcome::NativeWorkUnconfirmed { error, .. } => Err(error.clone()),
        }
    }
}
