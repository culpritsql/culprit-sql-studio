//! An incident carries the exact controller revision and the native action receipts.
//! A reader can rerender its language only after matching the complete saved rendering.
use super::{
    DerivedCase, DerivedDiagnosisDescription, DerivedEarlierAnswer,
    messages::DerivedIncidentMessages,
    valid_derived_utc as utc,
    validation::{valid_context, valid_prose, within_record_limit},
};
use crate::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, reports::incident_history_report::IncidentHistoryEntry,
    source_observation::DIAGNOSTICS_SOURCE,
};
use culprit_model::{
    EngineId, ObservationBounds, Result, TelemetryInterval,
    derived_diagnosis::{DerivedDisplayContext, valid_derived_label as label},
    dialect::grammar::GrammarProfile,
    error_detail::DeliveryProblem,
    i18n::Message,
    moment::{Happened, MomentTrouble},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, try_from = "DerivedIncidentWire")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedIncident {
    pub analysis_id: String,
    /// The engine of the server that it happened on. A reader has only this record, and some of what a client reports
    /// means something on one engine only.
    pub engine: EngineId,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub entry: IncidentHistoryEntry,
    pub original_interval: Option<TelemetryInterval>,
    /// Only one that was over at once has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub trouble: Option<MomentTrouble>,
    pub revision_reference: DiagnosticEvidenceRef,
    pub victim_summary: String,
    pub case: DerivedCase,
    /// Named if a part of the case was seen in originals that this analysis couldn't read any more.
    pub earlier: Option<DerivedEarlierAnswer>,
    pub developer_action: String,
    pub verification: String,
    /// Every saved sentence is the rendering of a typed recipe, checked before replay.
    pub messages: DerivedIncidentMessages,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedIncidentWire {
    analysis_id: String,
    engine: EngineId,
    database: Option<IncidentDatabaseSelector>,
    display: DerivedDisplayContext,
    entry: IncidentHistoryEntry,
    original_interval: Option<TelemetryInterval>,
    #[serde(default)]
    trouble: Option<MomentTrouble>,
    revision_reference: DiagnosticEvidenceRef,
    victim_summary: String,
    case: DerivedCase,
    earlier: Option<DerivedEarlierAnswer>,
    developer_action: String,
    verification: String,
    messages: DerivedIncidentMessages,
}

impl TryFrom<DerivedIncidentWire> for DerivedIncident {
    type Error = culprit_model::error::Error;
    fn try_from(wire: DerivedIncidentWire) -> Result<Self> {
        let row = Self {
            analysis_id: wire.analysis_id,
            engine: wire.engine,
            database: wire.database,
            display: wire.display,
            entry: wire.entry,
            original_interval: wire.original_interval,
            trouble: wire.trouble,
            revision_reference: wire.revision_reference,
            victim_summary: wire.victim_summary,
            case: wire.case,
            earlier: wire.earlier,
            developer_action: wire.developer_action,
            verification: wire.verification,
            messages: wire.messages,
        };
        row.is_valid().then_some(row).ok_or_else(invalid)
    }
}

impl DerivedIncident {
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.revision_reference).chain(self.case.participants.evidence())
    }

    /// How often its trouble happened and when. `None` for one that lasts.
    pub fn happened(&self) -> Option<Happened> {
        let (moments, trouble) = self.entry.moments.as_ref().zip(self.trouble.clone())?;
        Some(Happened { trouble, times: moments.times, last: moments.last.at.clone() })
    }

    pub fn key(&self) -> String {
        self.entry.revision_id.clone()
    }

    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, &self.display)
            && self.entry.matches_revision(&self.revision_reference, DIAGNOSTICS_SOURCE)
            && valid_prose(&self.victim_summary)
            && valid_prose(&self.developer_action)
            && valid_prose(&self.verification)
            && self.has_recorded_wording()
            && self.case.is_valid()
            && self.trouble.as_ref().is_none_or(|trouble| valid_digest(&trouble.key) && self.entry.moments.is_some())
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
            && self.names_its_evidence(description)
    }

    fn has_recorded_wording(&self) -> bool {
        let messages = &self.messages;
        messages.victim_summary.matches_rendering(&self.victim_summary)
            && messages.developer_action.matches_rendering(&self.developer_action)
            && messages.verification.matches_rendering(&self.verification)
            && messages.matches_history(&self.entry)
    }

    /// What only the finished answer showed to be missing. Its recipe is saved with it, like that of every other sentence,
    /// because an incident with a sentence of which nobody knows the recipe is refused as a whole.
    pub fn add_limit(&mut self, limit: Message) {
        if !self.messages.reasons.contains(&limit) {
            self.entry.reasons.push(limit.clone().into());
            self.messages.reasons.push(limit);
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.messages.redact_for_grammar(grammar);
        self.case.redact_for_grammar(grammar);
        self.render_wording()
    }

    /// Make a stored incident ready for its reader: in the reader's language, and without the passwords that a client
    /// reported in its name. Never change the stored one.
    pub fn refresh_for_reader(&mut self) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.case.refresh_for_reader();
        self.render_wording()
    }

    fn render_wording(&mut self) -> Result<()> {
        let messages = &self.messages;
        messages.render_history(&mut self.entry)?;
        self.victim_summary = messages.victim_summary.render();
        self.developer_action = messages.developer_action.render();
        self.verification = messages.verification.render();
        Ok(())
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(test)]
mod tests;
