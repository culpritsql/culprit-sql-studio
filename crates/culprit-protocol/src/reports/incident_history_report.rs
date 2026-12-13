//! Read-only selected revision history. These display values never authorize source work or session actions.
use crate::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, NativeRecordIdentity,
    collector_fleet::DiagnosticAnalysisIssue, derived_diagnosis::valid_derived_utc,
};
use culprit_model::{MeasurementScope, SourceState, i18n::ReportText, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Bounds the selected immutable revision population, independently of UI pagination and native collection limits.
pub const MAX_INCIDENT_HISTORY_REVISIONS: usize = 256;

pub mod selection;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum IncidentHistoryProvenance {
    /// The original capture reader authenticated the selected revision bodies, not every referenced payload.
    AuthenticatedCapture,
    /// Canonical JSONL was structurally checked. No manifest, archive or source authority was authenticated.
    ImportedArtifact,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IncidentHistoryEvidence {
    pub label: ReportText,
    pub capture: DiagnosticCaptureRef,
    pub reference: Option<DiagnosticEvidenceRef>,
    /// A reference is retained; its underlying payload was not reopened by this history read.
    pub availability: ReportText,
}

impl IncidentHistoryEvidence {
    /// An older capture may be named without a row, even when it was not reopened.
    /// A row receipt always belongs to the exact capture named by this link.
    pub fn is_valid(&self) -> bool {
        match &self.reference {
            Some(row) => row.belongs_to(&self.capture) && row.is_valid(),
            None => self.capture.is_valid(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IncidentHistoryEntry {
    pub controller_version: u32,
    pub revision_id: String,
    pub episode_id: String,
    /// The existing canonical target ID preserves database/shared identity without exposing endpoints or paths.
    pub target_id: String,
    pub target_scope: MeasurementScope,
    pub scope_id: String,
    pub source: String,
    pub scope: MeasurementScope,
    pub scope_label: ReportText,
    /// Controller revision order remains an exact decimal; JavaScript numbers cannot replace it.
    pub revision: String,
    pub previous_revision: Option<String>,
    pub predecessor_selected: bool,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: DiagnosticAnalysisStatus,
    pub title: ReportText,
    pub phase: ReportText,
    pub first_seen_at: String,
    pub last_seen_at: String,
    /// Collector analysis time, never an invented native recovery or event timestamp.
    pub recorded_at: String,
    pub original: Option<DiagnosticEvidenceRef>,
    pub evidence: Vec<IncidentHistoryEvidence>,
    pub input_references: u32,
    /// The recorded attempt's recipe, without its private focus/approval or any executable authority.
    pub followup_recipe: Option<String>,
    pub followup_recipe_version: Option<u32>,
    pub issue: Option<DiagnosticAnalysisIssue>,
    pub reasons: Vec<ReportText>,
    /// Historical guidance only; no executable session action or fresh-source authority is carried here.
    pub next_step: ReportText,
}

fn revision_number(value: &str) -> Option<u64> {
    if !matches!(value.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    value.parse().ok()
}

impl IncidentHistoryEntry {
    /// The compact record must refer to the issued controller revision. The original
    /// capture reader remains responsible for authenticating the underlying bodies.
    pub fn matches_revision(&self, reference: &DiagnosticEvidenceRef, source: &str) -> bool {
        reference.is_valid()
            && matches!(&reference.native_key, NativeRecordIdentity::Operational { source: owner, key }
                if owner == source && key == &self.revision_id)
            && self.controller_version > 0
            && valid_digest(&self.episode_id)
            && valid_digest(&self.revision_id)
            && valid_digest(&self.target_id)
            && valid_digest(&self.scope_id)
            && self.has_valid_predecessor()
            && valid_derived_utc(&self.recorded_at)
            && self.original.as_ref().is_none_or(|original| original == reference)
            && self.evidence.iter().all(IncidentHistoryEvidence::is_valid)
    }

    fn has_valid_predecessor(&self) -> bool {
        let Some(current) = revision_number(&self.revision) else { return false };
        match &self.previous_revision {
            None => current == 1,
            Some(previous) => revision_number(previous) == Some(current - 1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IncidentHistoryReport {
    pub provenance: IncidentHistoryProvenance,
    /// Complete reading of the selected input says nothing about unselected revisions/controller state.
    pub selected_read_complete: bool,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<IncidentHistoryEntry>,
}
