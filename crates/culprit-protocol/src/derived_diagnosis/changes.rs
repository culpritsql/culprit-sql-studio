//! A pair of event rows must use the exact captures, order and clock of its recorded evaluation.
//! A folded settings event is capture-wide and must not invent a pair of row receipts.
use super::validation::{valid_context, valid_receipts, within_record_limit};
use super::{DerivedChangeEvaluation, DerivedDiagnosisDescription, DerivedInputReference, derived_instant};
use crate::{DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity, TelemetryStream};
use culprit_model::{
    derived_diagnosis::{DerivedDisplayContext, DerivedInputRole, DerivedOutputCoverage, valid_derived_label as label},
    dialect::grammar::GrammarProfile,
    events::{ChangeEvent, EventAction, EventKind, EventSource},
    reports::jobs::NativeJobIdentity,
    sql::{ProseSource, redact_prose_for_grammar},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedChange<Identity> {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub change: ChangeEvent<Identity>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
}

impl<Identity> DerivedChange<Identity> {
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs.iter()
    }

    pub fn key(&self) -> String {
        self.change.id.clone()
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        let source = if self.change.source == EventSource::Mark { ProseSource::User } else { ProseSource::Engine };
        self.change.mark_id = None;
        self.change.title.redact(|message| redact_event_message(message, grammar, source));
        if let Some(detail) = &mut self.change.detail {
            detail.redact(|message| redact_event_message(message, grammar, source));
        }
    }
}

impl<Identity: NativeJobIdentity> DerivedChange<Identity> {
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, &self.display)
            && label(&self.change.id)
            && self.change.job_execution_is_valid()
            && self.change.job_execution.as_ref().is_none_or(|job| {
                let [input] = self.inputs.as_slice() else { return false };
                input.stream == TelemetryStream::OperationalSamples
                    && matches!(&input.native_key, NativeRecordIdentity::Operational { source, key }
                    if source == &job.reference.source && key == &job.reference.observation_key)
            })
            && valid_receipts(&self.inputs)
            && within_record_limit(self)
    }

    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && self.matches_evaluation(description)
            && self.referenced_evidence().all(|reference| description.contains_capture_for(reference))
    }
}

impl<Identity> DerivedChange<Identity> {
    /// Only the replication interpreter publishes a change exclusively for measured growth.
    /// An older event without its original comparison has no recorded direction.
    pub fn reports_regression(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.change.kind == EventKind::Replication
            && description.output_coverage.changes == DerivedOutputCoverage::Evaluated
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && self.matches_evaluation(description)
    }

    fn matches_evaluation(&self, description: &DerivedDiagnosisDescription) -> bool {
        let event = &self.change;
        match event.kind {
            EventKind::JobExecution => description.matches_job_change(&self.inputs),
            EventKind::Replication => {
                event.source == EventSource::Scans
                    && self.database.is_some()
                    && description.matches_replication_change(event.after.as_deref(), &event.at, &self.inputs)
            }
            EventKind::Setting => description.matches_settings_change(event, &self.inputs),
            EventKind::Table | EventKind::Index | EventKind::Statistics => {
                event.source == EventSource::Scans
                    && self.database.is_some()
                    && description.matches_catalog_change(event, &self.inputs)
            }
            _ => true,
        }
    }
}

/// Keep the catalog receipt while redacting both arguments and rendered text.
fn redact_event_message(message: &mut culprit_model::i18n::Message, grammar: &GrammarProfile, source: ProseSource) {
    culprit_model::redact::redact_message_values(message, &|text| redact_prose_for_grammar(text, grammar, source));
}

pub(super) fn valid_catalog_window(
    inputs: &[DerivedInputReference],
    previous_input: u16,
    current_input: u16,
    observed_after: &str,
    observed_until: &str,
) -> bool {
    let catalog = |index: u16| {
        inputs
            .get(usize::from(index))
            .filter(|input| input.role == DerivedInputRole::Catalog)
            .and_then(|input| input.catalog.as_ref())
    };
    let (Some(previous), Some(current)) = (catalog(previous_input), catalog(current_input)) else { return false };
    let (Some(after), Some(until)) = (derived_instant(observed_after), derived_instant(observed_until)) else {
        return false;
    };
    let (Some(previous_end), Some(current_start)) =
        (derived_instant(&previous.observed_until), derived_instant(&current.observed_from))
    else {
        return false;
    };
    previous_input != current_input
        && Some(after) == derived_instant(&previous.observed_from)
        && Some(until) == derived_instant(&current.observed_until)
        && after <= previous_end
        && previous_end <= current_start
        && current_start <= until
        && previous_end < until
}

impl DerivedDiagnosisDescription {
    fn matches_job_change(&self, receipts: &[DiagnosticEvidenceRef]) -> bool {
        let [receipt] = receipts else { return false };
        let NativeRecordIdentity::Operational { source, .. } = &receipt.native_key else { return false };
        self.change_evaluations.iter().any(|evaluation| {
            let DerivedChangeEvaluation::JobExecutions { input, assessment } = evaluation else { return false };
            self.inputs.get(usize::from(*input)).is_some_and(|input| receipt.belongs_to(&input.capture))
                && assessment.utc_placed_records > 0
                && assessment.sources.iter().any(|coverage| &coverage.source == source && coverage.observed_rows > 0)
        })
    }

    /// A complete reply contains one event for each UTC placement. The display cap
    /// applies only to job entries. Partial archive reads still check rows independently.
    pub(super) fn complete_job_events<Identity>(&self, changes: &[DerivedChange<Identity>]) -> bool {
        let events =
            changes.iter().filter(|row| row.change.kind == EventKind::JobExecution).flat_map(|row| &row.inputs);
        if !DiagnosticEvidenceRef::are_distinct(events.clone()) {
            return false;
        }
        self.change_evaluations.iter().all(|evaluation| {
            let DerivedChangeEvaluation::JobExecutions { input, assessment } = evaluation else { return true };
            let Some(original) = self.inputs.get(usize::from(*input)) else { return false };
            let mut observed: std::collections::HashMap<_, _> =
                assessment.sources.iter().map(|coverage| (&coverage.source, coverage.observed_rows)).collect();
            let mut placed = assessment.utc_placed_records;
            for receipt in events.clone().filter(|receipt| receipt.belongs_to(&original.capture)) {
                let NativeRecordIdentity::Operational { source, .. } = &receipt.native_key else { return false };
                let Some(available) = observed.get_mut(source) else { return false };
                if *available == 0 || placed == 0 {
                    return false;
                }
                *available -= 1;
                placed -= 1;
            }
            placed == 0
        })
    }

    fn matches_catalog_change<Identity>(
        &self,
        event: &ChangeEvent<Identity>,
        receipts: &[DiagnosticEvidenceRef],
    ) -> bool {
        let Some(table) = event.table.as_ref() else { return false };
        self.change_evaluations.iter().any(|evaluation| {
            let DerivedChangeEvaluation::Catalog {
                family,
                previous_input,
                current_input,
                observed_after,
                observed_until,
            } = evaluation
            else {
                return false;
            };
            if event.kind != family.kind()
                || event.after.as_ref() != Some(observed_after)
                || &event.at != observed_until
                || event.until.is_some()
                || event.by.is_some()
                || event.mark_id.is_some()
                || !family.subject(table, event.object.as_deref()).is_some_and(|name| event.has_subject(&name))
                || !receipts.iter().all(|row| family.accepts(&row.native_key))
            {
                return false;
            }
            let belongs = |input: u16, row: &DiagnosticEvidenceRef| {
                self.inputs.get(usize::from(input)).is_some_and(|original| row.belongs_to(&original.capture))
            };
            match (event.action, receipts) {
                (Some(EventAction::Changed), [before, after]) => {
                    self.matches_pair(*previous_input, *current_input, before, after)
                }
                (Some(EventAction::Created), [after]) if event.kind != EventKind::Statistics => {
                    belongs(*current_input, after)
                }
                (Some(EventAction::Dropped), [before]) if event.kind != EventKind::Statistics => {
                    belongs(*previous_input, before)
                }
                _ => false,
            }
        })
    }

    fn matches_settings_change<Identity>(
        &self,
        event: &ChangeEvent<Identity>,
        receipts: &[DiagnosticEvidenceRef],
    ) -> bool {
        let mut evaluated = false;
        for evaluation in &self.change_evaluations {
            let DerivedChangeEvaluation::Settings { previous_input, current_input, observed_after, observed_until } =
                evaluation
            else {
                continue;
            };
            evaluated = true;
            if !event.matches_settings_comparison(observed_after, observed_until) {
                continue;
            }
            match (event.object.as_deref(), receipts) {
                (None, []) => return true,
                (Some(_), [previous, current])
                    if matches!(previous.native_key, NativeRecordIdentity::Setting { .. })
                        && previous.native_key == current.native_key
                        && self.matches_pair(*previous_input, *current_input, previous, current) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        // A host may supply a capture-level event independently of the built-in comparison.
        !evaluated && receipts.is_empty()
    }

    fn matches_replication_change(&self, after: Option<&str>, at: &str, receipts: &[DiagnosticEvidenceRef]) -> bool {
        let [previous, current] = receipts else { return false };
        fn source(reference: &DiagnosticEvidenceRef) -> Option<&str> {
            match &reference.native_key {
                NativeRecordIdentity::Replication { source, .. } | NativeRecordIdentity::Operational { source, .. } => {
                    Some(source)
                }
                _ => None,
            }
        }
        source(previous).is_some_and(|name| source(current) == Some(name))
            && previous.stream == current.stream
            && self.change_evaluations.iter().any(|evaluation| {
                let DerivedChangeEvaluation::Replication {
                    previous_input,
                    current_input,
                    observed_after,
                    observed_until,
                } = evaluation
                else {
                    return false;
                };
                after == Some(observed_after.as_str())
                    && at == observed_until
                    && self.matches_pair(*previous_input, *current_input, previous, current)
            })
    }

    fn matches_pair(
        &self,
        previous_input: u16,
        current_input: u16,
        previous: &DiagnosticEvidenceRef,
        current: &DiagnosticEvidenceRef,
    ) -> bool {
        previous.capture != current.capture
            && self.inputs.get(usize::from(previous_input)).is_some_and(|input| previous.belongs_to(&input.capture))
            && self.inputs.get(usize::from(current_input)).is_some_and(|input| current.belongs_to(&input.capture))
    }
}

#[cfg(test)]
pub(crate) mod tests;
