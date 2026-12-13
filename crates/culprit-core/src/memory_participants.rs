//! Native reservations and tracked session allocations have different meanings. Their explanations reference
//! captured facts without copying native data or declaring a current statement to be the allocating statement.
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MemoryParticipantsReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<MemoryParticipantExplanation>,
    /// Each independently verified resource roster is retained once for this read, never once per waiter.
    pub admission_resources: Vec<MemoryGrantAdmission>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MemoryParticipantExplanation {
    /// The native observation's key in this capture, not an incident or causal-owner identity.
    pub observation_key: String,
    /// Exact native reference also permits a scan UI to find its bare native row without hashing identifiers.
    pub observation_identity: culprit_model::identity::NativeIdentity,
    /// A qualified same-read observation, never an exclusive owner, pressure grade or recovery verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mechanism: Option<MemoryParticipantMechanism>,
    /// The same original request qualified by the shared interpretation over the entire supplied population.
    /// None withholds positive request/SQL context; this display reference grants no new source authority.
    pub qualified_request: Option<culprit_model::ActivityKey>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    /// Same-read admission context only. It neither establishes a blocker nor complete shared-resource coverage.
    pub grant_admission: Option<culprit_model::identity::NativeIdentity>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum MemoryParticipantMechanism {
    /// A positive reservation and the same bound request's coordinator output wait were observed together.
    /// It does not establish which statement acquired the grant or why the client result transfer waited.
    ReservationDuringClientOutputWait,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MemoryGrantAdmission {
    pub resource: culprit_model::identity::NativeIdentity,
    pub participants: Vec<MemoryParticipantReference>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct MemoryParticipantReference {
    pub observation_key: String,
    pub observation_identity: culprit_model::identity::NativeIdentity,
}
