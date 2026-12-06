//! Portable reader-explanation and probe-outcome types for provider acquisition reports.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::reports::source_overhead::{SourceConnectionExplanation, SourceNativeIntervalExplanation};
use crate::{Error, ServerInfo};

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ReadWorkExplanation {
    pub summary: String,
    pub template_order: Vec<u32>,
    pub connection_work: Option<SourceConnectionExplanation>,
    pub native_interval: Option<SourceNativeIntervalExplanation>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ProviderReaderExplanation {
    pub reader_id: u32,
    pub work: ReadWorkExplanation,
    pub setup_work: Option<ReadWorkExplanation>,
}

#[derive(Serialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum OriginalProbeResult {
    Connected {
        server: ServerInfo,
    },
    Failed {
        error: Error,
    },
    /// No original output was materialized after failed finalization; this establishes no original failure.
    NotMaterialized,
}

#[derive(Serialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProbeOutcome {
    Connected { server: ServerInfo },
    Failed { error: Error },
    NativeWorkUnconfirmed { original: OriginalProbeResult, error: Error },
    FinalizationFailed { original: OriginalProbeResult, error: Error },
}
