//! Presentation selects bounded original fields. It performs no attribution, native classification or arithmetic.

use super::super::cases::{CONTEXT_LIMIT, Case, preview, truncated};
use super::*;
use culprit_core::{DerivedIncident, IncidentAnalysisContext, IncidentEvidenceRelationship, IncidentReadReport};
use culprit_model::{EngineId, error::Result, time::TelemetryInterval};
use culprit_protocol::{
    CollectedEvidenceMetrics, IncidentDatabaseSelector, IncidentInterpretation, IncidentReadGap, OtherInterpretation,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    collector_fleet::DiagnosticAnalysisIssue, diagnostic_revision::Moments,
};
use serde::Serialize;

const INCIDENT_LIMIT: usize = 5;
const HISTORY_LIMIT: usize = 8;

pub(super) fn value(report: &IncidentReadReport) -> Result<Value> {
    let mut output = Presentation::new(report);
    while !super::super::response::admits(&output)? {
        if !output.trim() {
            return Err(super::super::response::presentation_too_large());
        }
    }
    super::super::response::value(output)
}
#[derive(Serialize)]
pub(in crate::tools) struct Presentation<'a> {
    database: &'a IncidentDatabaseSelector,
    from: &'a str,
    until: &'a str,
    recorded_before: &'a str,
    discovery_complete: bool,
    presentation_complete: bool,
    source_context: String,
    incidents_available: usize,
    incidents_omitted: usize,
    incidents: Vec<Incident<'a>>,
    history: History<'a>,
    relationships_available: usize,
    relationships_omitted: usize,
    relationships: Vec<&'a IncidentEvidenceRelationship>,
    analyses_available: usize,
    analyses_omitted: usize,
    analyses: Vec<&'a IncidentAnalysisContext>,
    gaps_available: usize,
    gaps_omitted: usize,
    gaps: Vec<&'a IncidentReadGap>,
    archive_work: &'a CollectedEvidenceMetrics,
    candidate_rows: u32,
}
impl<'a> Presentation<'a> {
    pub(in crate::tools) fn new(report: &'a IncidentReadReport) -> Self {
        let mut value = Self {
            database: &report.database,
            from: &report.from,
            until: &report.until,
            recorded_before: &report.recorded_before,
            discovery_complete: report.discovery_complete,
            presentation_complete: false,
            source_context: culprit_model::t!("mcp.incident.source_context"),
            incidents_available: report.incidents.len(),
            incidents_omitted: 0,
            incidents: report.incidents.iter().take(INCIDENT_LIMIT).map(|row| Incident::new(report, row)).collect(),
            history: History::new(&report.history),
            relationships_available: report.relationships.len(),
            relationships_omitted: 0,
            relationships: report.relationships.iter().take(CONTEXT_LIMIT).collect(),
            analyses_available: report.analyses.len(),
            analyses_omitted: 0,
            analyses: report.analyses.iter().take(CONTEXT_LIMIT).collect(),
            gaps_available: report.gaps.len(),
            gaps_omitted: 0,
            gaps: report.gaps.iter().take(CONTEXT_LIMIT).collect(),
            archive_work: &report.archive_work,
            candidate_rows: report.candidate_rows,
        };
        value.recount();
        value
    }
    pub(in crate::tools) fn is_complete(&self) -> bool {
        self.presentation_complete
    }
    fn recount(&mut self) {
        self.incidents_omitted = self.incidents_available - self.incidents.len();
        self.relationships_omitted = self.relationships_available - self.relationships.len();
        self.analyses_omitted = self.analyses_available - self.analyses.len();
        self.gaps_omitted = self.gaps_available - self.gaps.len();
        self.history.recount();
        self.presentation_complete = self.incidents_omitted == 0
            && self.relationships_omitted == 0
            && self.analyses_omitted == 0
            && self.gaps_omitted == 0
            && self.history.complete()
            && self.incidents.iter().all(Incident::complete);
    }
    pub(in crate::tools) fn trim(&mut self) -> bool {
        let removed = self.relationships.pop().is_some()
            || self.analyses.pop().is_some()
            || self.gaps.pop().is_some()
            || self.history.entries.pop().is_some()
            || self.incidents.iter_mut().rev().any(Incident::trim)
            || self.incidents.pop().is_some();
        self.recount();
        removed
    }
}
#[derive(Serialize)]
struct History<'a> {
    provenance: culprit_protocol::reports::incident_history_report::IncidentHistoryProvenance,
    selected_read_complete: bool,
    source_state: Option<culprit_model::coverage::SourceState>,
    source_reason: Option<String>,
    title: String,
    summary: String,
    limitations: Vec<String>,
    limitations_available: usize,
    limitations_omitted: usize,
    entries_available: usize,
    entries_omitted: usize,
    entries: Vec<HistoryEntry<'a>>,
    text_truncated: bool,
}
impl<'a> History<'a> {
    fn new(report: &'a culprit_protocol::reports::incident_history_report::IncidentHistoryReport) -> Self {
        Self {
            provenance: report.provenance,
            selected_read_complete: report.selected_read_complete,
            source_state: report.source_state,
            source_reason: report.source_reason.as_deref().map(preview),
            title: preview(&report.title),
            summary: preview(&report.summary),
            limitations: report.limitations.iter().take(CONTEXT_LIMIT).map(|text| preview(text)).collect(),
            limitations_available: report.limitations.len(),
            limitations_omitted: report.limitations.len().saturating_sub(CONTEXT_LIMIT),
            entries_available: report.entries.len(),
            entries_omitted: 0,
            entries: report.entries.iter().take(HISTORY_LIMIT).map(HistoryEntry::new).collect(),
            text_truncated: [&report.title, &report.summary].into_iter().any(|text| truncated(text))
                || report.source_reason.as_deref().is_some_and(truncated)
                || report.limitations.iter().take(CONTEXT_LIMIT).any(|text| truncated(text)),
        }
    }
    fn recount(&mut self) {
        self.entries_omitted = self.entries_available - self.entries.len();
    }
    fn complete(&self) -> bool {
        self.entries_omitted == 0
            && self.limitations_omitted == 0
            && !self.text_truncated
            && self.entries.iter().all(HistoryEntry::complete)
    }
}
#[derive(Serialize)]
struct HistoryEntry<'a> {
    controller_version: u32,
    episode_id: &'a str,
    revision_id: &'a str,
    revision: culprit_protocol::EpisodeRevision,
    previous_revision: Option<culprit_protocol::EpisodeRevision>,
    predecessor_selected: bool,
    lifecycle: DiagnosticLifecycle,
    analysis: DiagnosticAnalysisStatus,
    source: &'a str,
    target_id: &'a str,
    target_scope: culprit_model::MeasurementScope,
    scope_id: &'a str,
    scope: culprit_model::MeasurementScope,
    scope_label: String,
    title: String,
    phase: String,
    /// When it happened, if it was over at once. The times below only say when Culprit read of it.
    moments: &'a Option<Moments>,
    first_seen_at: &'a str,
    last_seen_at: &'a str,
    recorded_at: &'a str,
    original: &'a Option<DiagnosticEvidenceRef>,
    issue: &'a Option<DiagnosticAnalysisIssue>,
    reasons: Vec<String>,
    reasons_available: usize,
    reasons_omitted: usize,
    next_step: String,
    input_references: u32,
    followup_recipe: &'a Option<String>,
    followup_recipe_version: Option<u32>,
    evidence: Vec<HistoryEvidence<'a>>,
    evidence_available: usize,
    evidence_omitted: usize,
    text_truncated: bool,
}
impl<'a> HistoryEntry<'a> {
    fn new(entry: &'a IncidentHistoryEntry) -> Self {
        Self {
            controller_version: entry.controller_version,
            episode_id: &entry.episode_id,
            revision_id: &entry.revision_id,
            revision: entry.revision,
            previous_revision: entry.previous_revision,
            predecessor_selected: entry.predecessor_selected,
            lifecycle: entry.lifecycle,
            analysis: entry.analysis,
            source: &entry.source,
            target_id: &entry.target_id,
            target_scope: entry.target_scope,
            scope_id: &entry.scope_id,
            scope: entry.scope,
            scope_label: preview(&entry.scope_label),
            title: preview(&entry.title),
            phase: preview(&entry.phase),
            moments: &entry.moments,
            first_seen_at: entry.first_seen_at.as_str(),
            last_seen_at: entry.last_seen_at.as_str(),
            recorded_at: entry.recorded_at.as_str(),
            original: &entry.original,
            issue: &entry.issue,
            reasons: entry.reasons.iter().take(CONTEXT_LIMIT).map(|text| preview(text)).collect(),
            reasons_available: entry.reasons.len(),
            reasons_omitted: entry.reasons.len().saturating_sub(CONTEXT_LIMIT),
            next_step: preview(&entry.next_step),
            input_references: entry.input_references,
            followup_recipe: &entry.followup_recipe,
            followup_recipe_version: entry.followup_recipe_version,
            evidence: entry.evidence.iter().take(CONTEXT_LIMIT).map(HistoryEvidence::new).collect(),
            evidence_available: entry.evidence.len(),
            evidence_omitted: entry.evidence.len().saturating_sub(CONTEXT_LIMIT),
            text_truncated: [&entry.title, &entry.phase, &entry.scope_label, &entry.next_step]
                .into_iter()
                .any(|text| truncated(text))
                || entry.reasons.iter().take(CONTEXT_LIMIT).any(|text| truncated(text)),
        }
    }
    fn complete(&self) -> bool {
        !self.text_truncated
            && self.reasons_omitted == 0
            && self.evidence_omitted == 0
            && self.evidence.iter().all(|row| !row.text_truncated)
    }
}
#[derive(Serialize)]
struct HistoryEvidence<'a> {
    label: String,
    capture: &'a DiagnosticCaptureRef,
    reference: &'a Option<DiagnosticEvidenceRef>,
    availability: String,
    text_truncated: bool,
}
impl<'a> HistoryEvidence<'a> {
    fn new(row: &'a IncidentHistoryEvidence) -> Self {
        Self {
            label: preview(&row.label),
            capture: &row.capture,
            reference: &row.reference,
            availability: preview(&row.availability),
            text_truncated: truncated(&row.label) || truncated(&row.availability),
        }
    }
}
#[derive(Serialize)]
struct Incident<'a> {
    analysis_id: &'a str,
    engine: &'a EngineId,
    /// Set if other rules made this analysis or others of the same state exist.
    interpretation: Option<Interpretation<'a>>,
    entry: HistoryEntry<'a>,
    original_interval: &'a Option<TelemetryInterval>,
    revision_reference: &'a DiagnosticEvidenceRef,
    victim_summary: String,
    #[serde(flatten)]
    case: Case<'a>,
    developer_action: String,
    verification: String,
    text_truncated: bool,
}
impl<'a> Incident<'a> {
    fn new(report: &'a IncidentReadReport, row: &'a DerivedIncident) -> Self {
        Self {
            analysis_id: &row.analysis_id,
            interpretation: report.interpretation(&row.analysis_id, &row.entry.revision_id).map(Interpretation::new),
            engine: &row.engine,
            entry: HistoryEntry::new(&row.entry),
            original_interval: &row.original_interval,
            revision_reference: &row.revision_reference,
            victim_summary: preview(&row.victim_summary),
            case: Case::new(&row.case),
            developer_action: preview(&row.developer_action),
            verification: preview(&row.verification),
            text_truncated: [&row.victim_summary, &row.developer_action, &row.verification]
                .into_iter()
                .any(|text| truncated(text)),
        }
    }
    fn complete(&self) -> bool {
        !self.text_truncated
            && self.entry.complete()
            && self.interpretation.as_ref().is_none_or(Interpretation::complete)
            && self.case.complete()
    }
    fn trim(&mut self) -> bool {
        self.case.trim()
    }
}
#[derive(Serialize)]
struct Interpretation<'a> {
    explanation: String,
    rules_version: &'a str,
    by_current_rules: bool,
    others: Vec<&'a OtherInterpretation>,
    others_omitted: usize,
    text_truncated: bool,
}
impl<'a> Interpretation<'a> {
    fn new(row: &'a IncidentInterpretation) -> Self {
        Self {
            explanation: preview(&row.explanation),
            rules_version: &row.rules_version,
            by_current_rules: row.by_current_rules,
            others: row.others.iter().take(CONTEXT_LIMIT).collect(),
            others_omitted: row.others.len().saturating_sub(CONTEXT_LIMIT),
            text_truncated: truncated(&row.explanation),
        }
    }
    fn complete(&self) -> bool {
        self.others_omitted == 0 && !self.text_truncated
    }
}
