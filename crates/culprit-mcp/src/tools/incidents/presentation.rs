//! Presentation selects bounded original fields. It performs no attribution, native classification or arithmetic.

use super::*;
use culprit_checks::{blocking::code_note, case::words};
use culprit_core::{DerivedIncident, IncidentAnalysisContext, IncidentEvidenceRelationship, IncidentReadReport};
use culprit_model::{
    ClientName, EngineId, NativeQueryIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedLockBasis, DerivedParticipantRole, DerivedUnseen},
    error::Result,
    i18n::Message,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    time::TelemetryInterval,
};
use culprit_protocol::{
    CollectedEvidenceMetrics, IncidentDatabaseSelector, IncidentReadGap,
    derived_diagnosis::participants::{
        DerivedActor, DerivedHistoryMatch, DerivedHistoryPlan, DerivedNarrowing, DerivedParticipant,
        DerivedParticipantStatement, DerivedSharedWait, DerivedSighting, DerivedStatement, DerivedStatementIdentity,
        DerivedStatementProof, DerivedStatementSupport, DerivedUnproven, DerivedWaitEdge, ResponsiblePart,
    },
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    collector_fleet::DiagnosticAnalysisIssue,
};
use serde::Serialize;
use std::collections::BTreeSet;

const INCIDENT_LIMIT: usize = 5;
const HISTORY_LIMIT: usize = 8;
const PARTICIPANT_LIMIT: usize = 12;
const STATEMENT_LIMIT: usize = 5;
const CONTEXT_LIMIT: usize = 16;
const TEXT_CHARS: usize = 1024;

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
            incidents: report.incidents.iter().take(INCIDENT_LIMIT).map(Incident::new).collect(),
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
    entry: HistoryEntry<'a>,
    original_interval: &'a Option<TelemetryInterval>,
    revision_reference: &'a DiagnosticEvidenceRef,
    victim_summary: String,
    attribution_status: DerivedAttributionStatus,
    attribution: String,
    participants: Cut<Participant<'a>>,
    edges: Cut<Said<&'a DerivedWaitEdge>>,
    shared_waits: Cut<Said<&'a DerivedSharedWait>>,
    parts: Cut<Said<&'a ResponsiblePart>>,
    not_saved: NotSaved,
    mechanism: Option<String>,
    developer_action: String,
    verification: String,
    text_truncated: bool,
}
/// What the case had, and what was too much for the saved record.
#[derive(Serialize)]
struct NotSaved {
    participants: u32,
    edges: u32,
    shared_waits: u32,
}
impl<'a> Incident<'a> {
    fn new(row: &'a DerivedIncident) -> Self {
        let case = &row.participants;
        Self {
            analysis_id: &row.analysis_id,
            engine: &row.engine,
            entry: HistoryEntry::new(&row.entry),
            original_interval: &row.original_interval,
            revision_reference: &row.revision_reference,
            victim_summary: preview(&row.victim_summary),
            attribution_status: row.attribution_status,
            attribution: words::status(row.attribution_status).render(),
            // The most important ones come first, and a cut leaves out the end.
            participants: Cut::new(&case.entries, PARTICIPANT_LIMIT, Participant::new),
            edges: Cut::new(&case.edges, CONTEXT_LIMIT, |edge| Said::new(edge, &words::wait(edge, case))),
            shared_waits: Cut::new(&case.shared_waits, CONTEXT_LIMIT, |wait| {
                Said::new(wait, &[words::shared_wait(wait)])
            }),
            parts: Cut::new(&case.parts, CONTEXT_LIMIT, |part| Said::new(part, &words::responsible_part(part, case))),
            not_saved: NotSaved {
                participants: case.omitted_entries,
                edges: case.omitted_edges,
                shared_waits: case.omitted_shared_waits,
            },
            mechanism: row.mechanism.as_deref().map(preview),
            developer_action: preview(&row.developer_action),
            verification: preview(&row.verification),
            text_truncated: [&row.victim_summary, &row.developer_action, &row.verification]
                .into_iter()
                .any(|text| truncated(text))
                || row.mechanism.as_deref().is_some_and(truncated),
        }
    }
    fn complete(&self) -> bool {
        !self.text_truncated
            && self.entry.complete()
            && self.participants.complete(Participant::complete)
            && self.edges.complete(Said::complete)
            && self.shared_waits.complete(Said::complete)
            && self.parts.complete(Said::complete)
    }
    fn trim(&mut self) -> bool {
        self.shared_waits.trim()
            || (self.edges.items.len() >= self.participants.items.len() && self.edges.trim())
            || self.participants.trim()
            || self.parts.trim()
    }
}
/// The start of a list, and how much of it is left out.
#[derive(Serialize)]
struct Cut<T> {
    items: Vec<T>,
    available: usize,
    omitted: usize,
}
impl<T> Cut<T> {
    fn new<'a, Row>(rows: &'a [Row], most: usize, show: impl FnMut(&'a Row) -> T) -> Self {
        let items: Vec<T> = rows.iter().take(most).map(show).collect();
        Self { available: rows.len(), omitted: rows.len() - items.len(), items }
    }
    fn trim(&mut self) -> bool {
        let removed = self.items.pop().is_some();
        self.omitted = self.available - self.items.len();
        removed
    }
    fn complete(&self, item: impl Fn(&T) -> bool) -> bool {
        self.omitted == 0 && self.items.iter().all(item)
    }
}
/// A part of the case with the sentences that say what it means.
#[derive(Serialize)]
struct Said<T> {
    #[serde(flatten)]
    row: T,
    meaning: Vec<String>,
    text_truncated: bool,
}
impl<T> Said<T> {
    fn new(row: T, messages: &[Message]) -> Self {
        let texts: Vec<String> = messages.iter().map(Message::render).collect();
        Self {
            row,
            meaning: texts.iter().map(|text| preview(text)).collect(),
            text_truncated: texts.iter().any(|text| truncated(text)),
        }
    }
    fn complete(&self) -> bool {
        !self.text_truncated
    }
}
#[derive(Serialize)]
struct Participant<'a> {
    id: &'a str,
    name: String,
    actor: &'a Option<DerivedActor>,
    roles: &'a BTreeSet<DerivedParticipantRole>,
    part_in_case: Vec<String>,
    client: &'a Option<ActivityClient>,
    client_library: &'a Option<ClientName>,
    client_process_id: &'a Option<String>,
    sightings: Cut<&'a DerivedSighting>,
    unseen: Option<DerivedUnseen>,
    statements: Cut<Said<Statement<'a>>>,
    /// Statements of which one is responsible, and nothing says which.
    narrowed: Cut<Said<Narrowed<'a>>>,
    unproven: Option<Said<&'a DerivedUnproven>>,
    /// Without the rows that the sightings name already.
    evidence: Cut<&'a DiagnosticEvidenceRef>,
}
impl<'a> Participant<'a> {
    fn new(row: &'a DerivedParticipant) -> Self {
        let mut evidence: Vec<&DiagnosticEvidenceRef> = Vec::new();
        for receipt in row.receipts() {
            if !evidence.contains(&receipt) && !row.sightings.iter().any(|seen| seen.evidence == *receipt) {
                evidence.push(receipt);
            }
        }
        Self {
            id: row.id(),
            name: preview(&words::who(row).render()),
            actor: &row.actor,
            roles: &row.roles,
            part_in_case: words::part_in_case(row).iter().map(Message::render).collect(),
            client: &row.client,
            client_library: &row.client_library,
            client_process_id: &row.client_process_id,
            sightings: Cut::new(&row.sightings, STATEMENT_LIMIT, |seen| seen),
            unseen: row.unseen,
            statements: Cut::new(&row.statements, STATEMENT_LIMIT, |known| {
                Said::new(Statement::of_participant(known), &words::statement(known))
            }),
            narrowed: Cut::new(&row.narrowed, STATEMENT_LIMIT, |narrowing| {
                Said::new(Narrowed::new(narrowing), &[words::narrowed(narrowing)])
            }),
            unproven: row.unproven.as_ref().map(|reason| Said::new(reason, &[words::unproven(reason)])),
            evidence: Cut::new(&evidence, CONTEXT_LIMIT, |receipt| *receipt),
        }
    }
    fn complete(&self) -> bool {
        self.sightings.omitted == 0
            && self.evidence.omitted == 0
            && self.statements.complete(|known| known.complete() && known.row.complete())
            && self.narrowed.complete(|few| few.complete() && few.row.statements.complete(Statement::complete))
            && self.unproven.as_ref().is_none_or(Said::complete)
    }
}
#[derive(Serialize)]
struct Narrowed<'a> {
    object: &'a str,
    checked: u32,
    shown_by: Option<DerivedLockBasis>,
    statements: Cut<Statement<'a>>,
}
impl<'a> Narrowed<'a> {
    fn new(row: &'a DerivedNarrowing) -> Self {
        Self {
            object: &row.object,
            checked: row.checked,
            shown_by: row.shown_by,
            statements: Cut::new(&row.statements, CONTEXT_LIMIT, |statement| Statement::new("possible", statement)),
        }
    }
}
#[derive(Serialize)]
struct Statement<'a> {
    kind: &'static str,
    support: &'a [DerivedStatementSupport],
    proof: Option<&'a DerivedStatementProof>,
    identity: &'a Option<DerivedStatementIdentity>,
    query_hash: &'a Option<String>,
    object: &'a Option<String>,
    observed_at: &'a Option<String>,
    /// It is never the text of a whole batch.
    sql: Sql<'a>,
    code: Option<Code<'a>>,
    query_history: Option<Said<InHistory<'a>>>,
}
impl<'a> Statement<'a> {
    fn of_participant(row: &'a DerivedParticipantStatement) -> Self {
        let statement = |kind| Self::new(kind, row.statement());
        match row {
            DerivedParticipantStatement::Suffered { .. } => statement("suffered"),
            DerivedParticipantStatement::Current { .. } => statement("current"),
            DerivedParticipantStatement::Previous { .. } => statement("previous"),
            DerivedParticipantStatement::Supported { support, .. } => Self { support, ..statement("supported") },
            DerivedParticipantStatement::Responsible { statement: known } => {
                Self { proof: Some(known.proof()), ..statement("responsible") }
            }
        }
    }
    fn new(kind: &'static str, row: &'a DerivedStatement) -> Self {
        Self {
            kind,
            support: &[],
            proof: None,
            identity: &row.identity,
            query_hash: &row.query_hash,
            object: &row.object,
            observed_at: &row.observed_at,
            sql: Sql::new(&row.sql),
            code: row
                .code
                .as_ref()
                .map(|code| Code { label: preview(&code_note(code).render()), batch: code.batch().map(Sql::new) }),
            query_history: row
                .history
                .as_ref()
                .map(|found| Said::new(InHistory::new(found), &words::in_history(found))),
        }
    }
    fn complete(&self) -> bool {
        self.sql.complete()
            && self.code.as_ref().and_then(|code| code.batch.as_ref()).is_none_or(Sql::complete)
            && self
                .query_history
                .as_ref()
                .is_none_or(|found| found.complete() && found.row.queries.omitted == 0 && found.row.plans.omitted == 0)
    }
}
#[derive(Serialize)]
struct Code<'a> {
    label: String,
    batch: Option<Sql<'a>>,
}
#[derive(Serialize)]
struct InHistory<'a> {
    #[serde(rename = "match")]
    found: &'static str,
    queries: Cut<&'a NativeQueryIdentity>,
    plans: Cut<&'a DerivedHistoryPlan>,
}
impl<'a> InHistory<'a> {
    fn new(row: &'a DerivedHistoryMatch) -> Self {
        let (found, queries, plans): (_, &[NativeQueryIdentity], &[DerivedHistoryPlan]) = match row {
            DerivedHistoryMatch::NoMatch { .. } => ("no-match", &[], &[]),
            DerivedHistoryMatch::Ambiguous { queries, .. } => ("ambiguous", queries, &[]),
            DerivedHistoryMatch::Family { queries, .. } => ("family", queries, &[]),
            DerivedHistoryMatch::Exact { query, plans, .. } => ("exact", std::slice::from_ref(query), plans),
        };
        Self {
            found,
            queries: Cut::new(queries, CONTEXT_LIMIT, |query| query),
            plans: Cut::new(plans, CONTEXT_LIMIT, |plan| plan),
        }
    }
}
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
enum Sql<'a> {
    Available { text: String, sha256: &'a str, redaction_version: u32, text_truncated: bool },
    Unavailable { reason: &'a PayloadUnavailable },
}
impl<'a> Sql<'a> {
    fn new(row: &'a DefinitionPayload) -> Self {
        match row {
            DefinitionPayload::Available { text, sha256, redaction_version, .. } => Self::Available {
                text: preview(text),
                sha256,
                redaction_version: *redaction_version,
                text_truncated: truncated(text),
            },
            DefinitionPayload::Unavailable { reason } => Self::Unavailable { reason },
        }
    }
    fn complete(&self) -> bool {
        !matches!(self, Self::Available { text_truncated: true, .. })
    }
}
pub(in crate::tools) fn preview(text: &str) -> String {
    culprit_model::format::excerpt(text, TEXT_CHARS).text
}
pub(in crate::tools) fn truncated(text: &str) -> bool {
    culprit_model::format::excerpt(text, TEXT_CHARS).truncated
}
