//! Current maintenance participation retains native scope and blocking direction, never statement lock ownership.
use crate::{ActivityPopulation, ActivityWaitOwner, DiagnosticEvidenceRef, NativeReadContext};
use culprit_model::{ActivityKey, Metric, coverage::SourceState, identity::NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::MaintenanceKind;

pub const MAX_MAINTENANCE_ENTRIES: usize = 256;
pub const MAX_MAINTENANCE_REFERENCES_PER_ENTRY: usize = 16;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(rename_all = "kebab-case")]
pub enum MaintenanceClassificationIssue {
    InvalidObservation,
    NoCurrentRequest,
    StatementUnavailable,
    StatementIdentityUnavailable,
    StatementTooLarge,
    InvalidStatement,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum MaintenanceClassification {
    Maintenance { kind: MaintenanceKind },
    OtherStatement,
    Unresolved { reason: MaintenanceClassificationIssue },
}

impl MaintenanceClassification {
    /// Current typed syntax is recorded at ingress. Never infer maintenance from command labels or redacted SQL.
    pub fn from_activity<Session: crate::activity::ActivitySession, Lock: crate::activity::ActivityLock>(
        observation: &crate::activity::ActivityPoint<Session, Lock>,
    ) -> Self {
        use MaintenanceClassification::{Maintenance, OtherStatement, Unresolved};
        use MaintenanceClassificationIssue::*;
        use culprit_model::StatementMaintenance;
        if !observation.is_valid() {
            return Unresolved { reason: InvalidObservation };
        }
        if observation.idle || observation.key.request.is_none() {
            return Unresolved { reason: NoCurrentRequest };
        }
        if observation.statement_identity.is_none() {
            return Unresolved { reason: StatementIdentityUnavailable };
        }
        if !observation.statement.is_available() {
            return Unresolved { reason: StatementUnavailable };
        }
        match observation.statement_maintenance {
            Some(StatementMaintenance::Maintenance { kind }) => Maintenance { kind },
            Some(StatementMaintenance::OtherStatement) => OtherStatement,
            Some(StatementMaintenance::InvalidStatement) => Unresolved { reason: InvalidStatement },
            Some(StatementMaintenance::StatementTooLarge) => Unresolved { reason: StatementTooLarge },
            None => Unresolved { reason: StatementUnavailable },
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
pub struct MaintenanceReference {
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
    /// Archive references identify the immutable original row. A direct native frame may have no archive receipt.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub evidence: Option<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum MaintenanceDirection {
    BlockingSession,
    Waiting,
    Both,
    Unlinked,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum MaintenanceRelationIssue {
    NativeScopeUnqualified,
    SessionOwnershipOnly,
    MultipleOwnerRequests,
    WaitOwnerUnavailable,
    ReferencesLimited,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct MaintenanceParticipation {
    pub reference: MaintenanceReference,
    pub kind: MaintenanceKind,
    pub direction: MaintenanceDirection,
    /// Qualified native waiters identify a blocking session, not the request that originally acquired its locks.
    pub affected: Vec<MaintenanceReference>,
    pub affected_count: u32,
    pub waiting_on: Vec<ActivityWaitOwner>,
    pub competing_requests: Vec<MaintenanceReference>,
    pub competing_request_count: u32,
    pub issues: Vec<MaintenanceRelationIssue>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct MaintenanceReport {
    pub source: String,
    pub context: NativeReadContext,
    pub native_epoch: Option<String>,
    pub population: ActivityPopulation,
    pub source_state: SourceState,
    pub source_reason: Option<String>,
    /// Warehouse/read completeness is independent of the original native population and source state.
    pub read_complete: bool,
    pub observed_rows: u32,
    pub native_rows: u32,
    pub maintenance_observations: u32,
    pub unclassified_requests: u32,
    pub entries: Vec<MaintenanceParticipation>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
}
