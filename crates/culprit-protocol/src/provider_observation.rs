//! Coverage, settlement and setup accounting recorded by an observed provider operation.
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
