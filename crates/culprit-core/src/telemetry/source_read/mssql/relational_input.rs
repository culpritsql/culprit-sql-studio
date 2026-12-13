//! One adverse request may ask about its independently observed current cached plan. The retained plan
//! never becomes that request's execution, runtime values or a harmful-reuse verdict.

use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, ExportedRecord, ObjectDefinitionFact, SnapshotDataset, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::ObservationBounds;
use culprit_model::error::Result;
use culprit_mssql::plan_cache::definitions::scope::retained_plan_proofs_match;
use culprit_mssql::source_read::relational_input::{
    RelationalInputAnswer, RelationalInputGap, RelationalInputSelection,
};
use culprit_mssql_portable::capture::MssqlQuestion;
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
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            original_source,
            original,
            source,
            capture,
        )?;
        let basis_context = self.original_context(original_source)?;
        if source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || capture.capture == work.capture
            || result.snapshot.dataset != SnapshotDataset::RetainedPlans
            || result.snapshot.records as usize != rows.len()
            || rows.len() > 1
            || ObservationBounds::new(observed_until, &result.context.observed_from).is_none()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let selection = match rows {
            [] => RelationalInputSelection::NotObserved,
            [(reference, row)] => {
                let TelemetryRecord::ObjectDefinition(definition) = result.record(reference, row)? else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                let ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlRetainedPlan(retained),
                )) = &definition.fact
                else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if !retained_plan_proofs_match(retained, source) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                RelationalInputSelection::from_retained(context, reference, retained)?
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
            result_context: result.context.clone(),
            source_state: result.snapshot.coverage_state()?,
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

#[cfg(test)]
mod tests;
