//! Portable provenance types recording the pipeline, extensions, collection, and origin of a report.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{ComponentVersion, identity::BaselineReference};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AnalysisStage {
    Prepare,
    Check,
    Refine,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AnalysisExtension {
    pub stage: AnalysisStage,
    pub id: String,
    pub version: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PipelineProvenance {
    pub prepare: Vec<String>,
    pub checks: Vec<String>,
    pub refine: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AnalysisOrigin {
    Snapshot,
    Collected,
    RetainedInput,
    PreparedReport,
    /// An explicit authenticated telemetry capture projected offline, without a newly collected server snapshot.
    ArchivedTelemetry,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CollectionProvenance {
    pub collector: ComponentVersion,
    pub started_at: String,
    pub completed_at: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AnalysisProvenance {
    pub analyzer: ComponentVersion,
    pub pipeline: PipelineProvenance,
    pub extensions: Vec<AnalysisExtension>,
    pub origin: AnalysisOrigin,
    pub collection: Option<CollectionProvenance>,
    pub previous_analyzer: Option<ComponentVersion>,
    pub baselines: Vec<BaselineReference>,
}
