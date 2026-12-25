//! An incident carries the exact controller revision and the native action receipts.
//! A reader can rerender its language only after matching the complete saved rendering.
use super::{
    CachedStatementEvidence, DerivedCaller, DerivedDiagnosisDescription, DerivedIncidentQuery, DerivedParticipants,
    messages::DerivedIncidentMessages,
    valid_derived_utc as utc,
    validation::{valid_context, valid_prose, within_record_limit},
};
use crate::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector,
    reports::incident_history_report::IncidentHistoryEntry,
    source_observation::DIAGNOSTICS_SOURCE,
    synthesis_output_budget::incident_queries::{attribution, valid_saved_details},
};
use culprit_model::{
    ObservationBounds, Result, TelemetryInterval,
    derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext, valid_derived_label as label},
    dialect::grammar::GrammarProfile,
    error_detail::DeliveryProblem,
    i18n::Message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(
    deny_unknown_fields,
    try_from = "DerivedIncidentWire<Session, Cached>",
    bound(deserialize = "Session: Deserialize<'de> + Serialize, Cached: Deserialize<'de> + CachedStatementEvidence")
)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedIncident<Session, Cached> {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub entry: IncidentHistoryEntry,
    pub original_interval: Option<TelemetryInterval>,
    pub revision_reference: DiagnosticEvidenceRef,
    pub victim_summary: String,
    pub affected_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    pub culprit_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    pub candidate_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    /// Who and what took part, and who waited for whom.
    pub participants: DerivedParticipants,
    pub attribution_status: DerivedAttributionStatus,
    pub mechanism: Option<String>,
    pub developer_action: String,
    pub verification: String,
    pub caller: Option<DerivedCaller<Session>>,
    /// Every saved sentence is the rendering of a typed recipe, checked before replay.
    pub messages: DerivedIncidentMessages,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedIncidentWire<Session, Cached> {
    analysis_id: String,
    database: Option<IncidentDatabaseSelector>,
    display: DerivedDisplayContext,
    entry: IncidentHistoryEntry,
    original_interval: Option<TelemetryInterval>,
    revision_reference: DiagnosticEvidenceRef,
    victim_summary: String,
    affected_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    culprit_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    candidate_queries: Vec<DerivedIncidentQuery<Session, Cached>>,
    participants: DerivedParticipants,
    attribution_status: DerivedAttributionStatus,
    mechanism: Option<String>,
    developer_action: String,
    verification: String,
    caller: Option<DerivedCaller<Session>>,
    messages: DerivedIncidentMessages,
}

impl<Session: Serialize, Cached: CachedStatementEvidence> TryFrom<DerivedIncidentWire<Session, Cached>>
    for DerivedIncident<Session, Cached>
{
    type Error = culprit_model::error::Error;
    fn try_from(wire: DerivedIncidentWire<Session, Cached>) -> Result<Self> {
        let row = Self {
            analysis_id: wire.analysis_id,
            database: wire.database,
            display: wire.display,
            entry: wire.entry,
            original_interval: wire.original_interval,
            revision_reference: wire.revision_reference,
            victim_summary: wire.victim_summary,
            affected_queries: wire.affected_queries,
            culprit_queries: wire.culprit_queries,
            candidate_queries: wire.candidate_queries,
            participants: wire.participants,
            attribution_status: wire.attribution_status,
            mechanism: wire.mechanism,
            developer_action: wire.developer_action,
            verification: wire.verification,
            caller: wire.caller,
            messages: wire.messages,
        };
        row.is_valid().then_some(row).ok_or_else(invalid)
    }
}

impl<Session, Cached> DerivedIncident<Session, Cached> {
    /// Display order is also the order of the artifact choices a reader may open.
    pub fn queries(&self) -> impl Iterator<Item = &DerivedIncidentQuery<Session, Cached>> {
        self.affected_queries.iter().chain(&self.culprit_queries).chain(&self.candidate_queries)
    }

    /// A reported owner and its waiter can legitimately have separate original receipts.
    pub fn callers(&self) -> impl Iterator<Item = &DerivedCaller<Session>> {
        self.queries().filter_map(|query| query.caller.as_ref()).chain(&self.caller)
    }

    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.revision_reference)
            .chain(self.queries().flat_map(|query| &query.evidence))
            .chain(self.callers().map(|caller| &caller.evidence))
            .chain(self.participants.evidence())
    }
}

impl<Session: Serialize, Cached: CachedStatementEvidence> DerivedIncident<Session, Cached> {
    pub fn key(&self) -> String {
        self.entry.revision_id.clone()
    }
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, &self.display)
            && self.entry.matches_revision(&self.revision_reference, DIAGNOSTICS_SOURCE)
            && valid_prose(&self.victim_summary)
            && valid_prose(&self.developer_action)
            && valid_prose(&self.verification)
            && self.mechanism.as_deref().is_none_or(valid_prose)
            && self.has_recorded_wording()
            && valid_saved_details(&self.affected_queries, &self.culprit_queries, &self.candidate_queries)
            && self.participants.is_valid()
            && self.has_content_for_its_status()
            && self.caller.as_ref().is_none_or(DerivedCaller::is_valid)
            && self.original_interval.as_ref().is_none_or(|interval| {
                label(&interval.native_id)
                    && utc(&interval.from)
                    && utc(&interval.until)
                    && ObservationBounds::new(&interval.from, &interval.until).is_some()
            })
            && within_record_limit(self)
    }
    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && self.referenced_evidence().all(|reference| description.contains_capture_for(reference))
            && self
                .participants
                .searched()
                .chain(self.participants.earlier_reads())
                .all(|capture| description.contains_capture(capture))
    }
}

impl<Session, Cached> DerivedIncident<Session, Cached> {
    fn has_recorded_wording(&self) -> bool {
        let messages = &self.messages;
        messages.victim_summary.matches_rendering(&self.victim_summary)
            && messages.developer_action.matches_rendering(&self.developer_action)
            && messages.verification.matches_rendering(&self.verification)
            && match (&messages.mechanism, &self.mechanism) {
                (Some(recipe), Some(text)) => recipe.matches_rendering(text),
                (None, None) => true,
                _ => false,
            }
            && messages.matches_history(&self.entry)
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.messages.redact_for_grammar(grammar);
        self.render_wording()?;
        for query in
            self.affected_queries.iter_mut().chain(&mut self.culprit_queries).chain(&mut self.candidate_queries)
        {
            query.sql.redact_for_grammar(grammar);
        }
        self.participants.redact_for_grammar(grammar);
        self.hide_secrets();
        Ok(())
    }

    fn hide_secrets(&mut self) {
        let callers = self
            .affected_queries
            .iter_mut()
            .chain(&mut self.culprit_queries)
            .chain(&mut self.candidate_queries)
            .map(|query| &mut query.caller);
        for caller in callers.chain([&mut self.caller]).flatten() {
            caller.hide_secrets();
        }
        self.participants.hide_secrets();
    }

    /// The lists say how much is known at least. A higher status needs a participant that can carry it.
    fn has_content_for_its_status(&self) -> bool {
        let listed = attribution(&self.culprit_queries, &self.candidate_queries);
        self.attribution_status == listed
            || (self.attribution_status > listed && self.participants.allows(self.attribution_status))
    }

    /// Make a stored incident ready for its reader: in the reader's language, and without the passwords that a client
    /// reported in its name. Never change the stored one.
    pub fn refresh_for_reader(&mut self) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.hide_secrets();
        self.render_wording()
    }

    fn render_wording(&mut self) -> Result<()> {
        let messages = &self.messages;
        messages.render_history(&mut self.entry)?;
        self.victim_summary = messages.victim_summary.render();
        self.mechanism = messages.mechanism.as_ref().map(Message::render);
        self.developer_action = messages.developer_action.render();
        self.verification = messages.verification.render();
        Ok(())
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::InvalidContract.error()
}
