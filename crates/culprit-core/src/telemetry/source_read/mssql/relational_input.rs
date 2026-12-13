//! One adverse request may ask about its independently observed current cached plan. The retained plan
//! never becomes that request's execution, runtime values or a harmful-reuse verdict.

use super::{MssqlAnswer, MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticReport, DiagnosticSignal, ExportedRecord, ObjectDefinitionFact,
    SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadAnswer, SourceReadExecutionScope,
    SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState, retained_plan_proofs_match,
};
use culprit_model::ObservationBounds;
use culprit_model::error::Result;
use culprit_model::{
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    workload::StatementOrigin,
};
use culprit_mssql::source_read::relational_input::{
    RelationalInputAnswer, RelationalInputGap, RelationalInputSelection,
};
use culprit_mssql::{plan_cache::runtime::CachedStatementContext, request_work::original::MssqlCurrentRequestPlan};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityCondition, SourceReadHeader};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    /// Every row and all EOF/receipt bytes are authenticated by the existing canonical reader before this call.
    pub fn relational_input_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<RelationalInputAnswer> {
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan {
            observation: work,
            context,
            observed_from,
            observed_until,
        }) = &self.prerequisite
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if source.observation.source_read_question()
            != Some(SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let authority = SourceReadExecutionScope::from_context(self.question, execution)?;
        let basis_context = self.original_context(original_source)?;
        if self.question != SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext)
            || !self.matches_basis(original_source, original, &authority)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || self.key()? != *focus_key
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || capture.capture == work.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || snapshot.dataset != SnapshotDataset::RetainedPlans
            || snapshot.records as usize != rows.len()
            || rows.len() > 1
            || ObservationBounds::new(observed_until, &execution.observed_from).is_none()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let selection = match rows {
            [] => RelationalInputSelection::NotObserved,
            [(reference, row)] => {
                reference.validate_canonical_record(source, &row.record)?;
                let TelemetryRecord::ObjectDefinition(definition) = &row.record else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                let ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlRetainedPlan(retained),
                )) = &definition.fact
                else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if row.capture != capture.capture
                    || reference.capture_ref() != *capture
                    || definition.source != culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE
                    || !retained_plan_proofs_match(retained, source)
                    || !retained.context.matches_locator(context)
                {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                if retained.context.identity.key()? == context.identity.key()?
                    && retained.context.query_hash == context.query_hash
                {
                    RelationalInputSelection::Observed {
                        observation: Box::new((*reference).clone()),
                        input_proof: retained.relational_input_proof.as_ref().map(|proof| Box::new(proof.clone())),
                        retained_plan_available: retained.batch_plan.payload.is_available(),
                    }
                } else {
                    RelationalInputSelection::IncarnationChanged
                }
            }
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        let answer = RelationalInputAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context,
            work: work.as_ref().clone(),
            current_cache: context.as_ref().clone(),
            cache_observed_from: observed_from.clone(),
            cache_observed_until: observed_until.clone(),
            result: capture.clone(),
            result_context: execution.as_ref().clone(),
            source_state: snapshot.coverage_state()?,
            selection,
            unresolved: RelationalInputGap::ALL.to_vec(),
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }

    pub(in crate::telemetry::source_read) fn matches_relational_input_answer(
        &self,
        answer: &RelationalInputAnswer,
    ) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan {
            observation, context, observed_from, observed_until,
        }) if observation.as_ref() == &answer.work && context.as_ref() == &answer.current_cache
            && observed_from == &answer.cache_observed_from && observed_until == &answer.cache_observed_until)
    }
}

impl SourceReadFocus {
    /// Only an already adverse original episode can acquire this context question. A TVP type, cached plan,
    /// estimate, or another query's current-work record cannot enroll an incident.
    pub(in crate::telemetry::source_read) fn from_current_work(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext)).is_some()
            || !matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
            || !matches!(&episode.report, Some(DiagnosticReport::CurrentRequestWork { observation }) if observation == reference)
        {
            return Ok(None);
        }
        let Some(point) = current_plan_point(source, &row.record) else { return Ok(None) };
        if !episode.matches_current_request_work_focus(point.focus)
            || reference.validate_canonical_record(source, &row.record).is_err()
            || reference.capture != row.capture
            || reference.batch_id != row.batch_id
            || row.payload_sha256()? != reference.payload_sha256
            || point.context.origin != StatementOrigin::Application
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let focus = Self {
            basis: Box::new(point.focus.parent.clone()),
            target: episode.scope.target.clone(),
            question: SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan {
                observation: Box::new(reference.clone()),
                context: Box::new(point.context.clone()),
                observed_from: point.from.into(),
                observed_until: point.until.into(),
            }),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }
    pub(in crate::telemetry::source_read) fn matches_current_plan_input<'a>(
        &self,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan {
            observation,
            context,
            observed_from,
            observed_until,
        }) = &self.prerequisite
        else {
            return false;
        };
        let TelemetryRecord::Activity(original) = &original_row.record else { return false };
        let mut rows = rows.into_iter();
        let Some((reference, row)) = rows.next() else { return false };
        if rows.next().is_some() || reference != observation.as_ref() {
            return false;
        }
        let record = TelemetryRecord::Operational(row.clone());
        let Some(point) = current_plan_point(source, &record) else { return false };
        point.context == context.as_ref()
            && point.from == observed_from
            && point.until == observed_until
            && point.focus.matches_parent(original_source, original, &self.basis)
            && self.matches_original(original_source, original_row)
            && reference.validate_canonical_record(source, &record).is_ok()
    }
}

pub(in crate::telemetry::source_read) struct CurrentPlanPoint<'a> {
    pub focus: &'a ActivityRequestFocus,
    pub context: &'a CachedStatementContext,
    pub from: &'a str,
    pub until: &'a str,
}
pub(in crate::telemetry::source_read) fn current_plan_point<'a>(
    source: &'a CollectionDescription,
    record: &'a TelemetryRecord,
) -> Option<CurrentPlanPoint<'a>> {
    let Some((CurrentRequestWorkProfile::MssqlRequest, snapshot, result)) =
        source.observation.current_request_work_result()
    else {
        return None;
    };
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(
                point,
            ))),
        ..
    }) = record
    else {
        return None;
    };
    let MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, .. } = &point.work.current_plan
    else {
        return None;
    };
    if !crate::telemetry::mssql_request_work_fits_source(point, source)
        || snapshot.records != 1
        || snapshot.coverage_state().ok()? != culprit_model::coverage::SourceState::Collected
        || result.binding != FocusedRequestBinding::Matched
        || result.membership != FocusedRequestMembership::Observed
    {
        return None;
    }
    Some(CurrentPlanPoint { focus: result.focus.as_deref()?, context, from: observed_from, until: observed_until })
}

impl DiagnosticEpisode {
    pub fn complete_relational_input_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        if !intent.matches_episode(self) || !intent.matches_result_source(source) || !self.needs_question(&intent.focus)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let answer = focus.relational_input_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(Box::new(answer)))),
            },
        )
    }
}

#[cfg(test)]
mod tests;
