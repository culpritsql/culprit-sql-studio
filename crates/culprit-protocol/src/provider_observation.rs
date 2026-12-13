//! Coverage, settlement and setup accounting recorded by an observed provider operation.
use crate::required_nullable;
use culprit_model::{Error, ErrorCode, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadDisposition {
    NotStarted,
    Quiescent,
    Unconfirmed,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadGap {
    NotInstrumented,
    PartialReaderCoverage,
    UnhookedEnrichment,
    UnhookedCancellation,
    OmittedReaders,
    ReaderAbandoned,
    MissingReaderSnapshot,
    MissingSetupSnapshot,
    UntrackedTasks,
    InvalidObservation,
    Oversized,
    ClientClockChanged,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadCoverage {
    Complete,
    Partial { gaps: Vec<ProviderReadGap> },
    Unavailable { reason: ProviderReadGap },
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderSetupAccounting {
    Unknown,
    IncludedInReaderWork,
    Separate,
    NotApplicable,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadKind {
    Probe,
    Scan,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReaderDisposition {
    Pending,
    Quiescent,
    Unconfirmed,
    Abandoned,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ProviderReadFailure {
    pub code: ErrorCode,
    #[serde(deserialize_with = "required_nullable")]
    pub stop: Option<CollectionStop>,
}
impl ProviderReadFailure {
    pub fn from_error(error: &Error) -> Self {
        let stop = match error.detail {
            Some(culprit_model::error::ErrorDetail::CollectionStopped(reason)) => Some(reason),
            _ => None,
        };
        Self { code: error.code, stop }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderFactoryOutcome {
    Pending,
    Constructed,
    Rejected { code: ErrorCode },
    Abandoned,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ProviderFactorySpan {
    pub client_started_at: String,
    #[serde(deserialize_with = "required_nullable")]
    pub client_finished_at: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub client_elapsed_ms: Option<f64>,
    pub outcome: ProviderFactoryOutcome,
}
