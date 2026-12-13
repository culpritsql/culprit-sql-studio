//! SQL Server task space records shared by interpretation and presentation.
use culprit_model::ActivityKey;
use culprit_model::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::plan::ActivityClient;
use culprit_model::plan::DefinitionPayload;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<TaskSpaceExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceExplanation {
    pub observation_key: String,
    pub task: TaskSpaceIdentity,
    pub activity: TaskAllocationActivity,
    /// Qualified current request sampled between its native checks, never the allocating statement.
    #[serde(deserialize_with = "Option::deserialize")]
    pub current_request: Option<TaskSpaceCurrentRequest>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

/// Current-at-capture request context. Its independent check interval does not date the task counters,
/// establish task continuity, identify the allocating statement or assign a module or temporary-space cause.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceCurrentRequest {
    pub request: ActivityKey,
    pub observed_from: String,
    pub observed_until: String,
    pub statement: DefinitionPayload,
    #[serde(deserialize_with = "Option::deserialize")]
    pub client: Option<ActivityClient>,
}

/// Positive allocation or deallocation counters identify observed native object classes, not current footprint,
/// spilled operators or allocating statements. A single positive class never establishes the other class's absence.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum TaskAllocationActivity {
    UserObjects,
    InternalObjects,
    Mixed,
    /// Every native allocation/deallocation counter was measured as zero at this point, not throughout a period.
    NoRecordedActivity,
    /// No positive counter was recorded and at least one native counter was unavailable.
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TaskSpaceIdentity {
    pub session_id: String,
    pub request_id: String,
    pub execution_context_id: String,
}
