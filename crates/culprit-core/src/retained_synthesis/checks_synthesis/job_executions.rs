//! Native job records enter Gold through the existing pure jobs interpreter and canonical original row references.
use super::{
    DerivedChange, JobExecutionProjection, OutputBudget, Result, RetainedAccess, SourceObservation, TelemetryRecord,
    invalid,
};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::locate_error;
use culprit_protocol::{
    IncidentDatabaseSelector,
    derived_diagnosis::{DerivedChangeEvaluation, DerivedDiagnosisDescription},
};
pub(super) struct JobExecutionPlan<'a> {
    original: &'a dyn OriginalProjection<NativeProjection>,
    projection: JobExecutionProjection,
}
impl<'a> JobExecutionPlan<'a> {
    pub fn select(primary: &'a dyn OriginalProjection<NativeProjection>) -> Result<Option<Self>> {
        if !matches!(&primary.source().observation, SourceObservation::Snapshot { header: None, scope: Some(scope), .. } if scope.is_jobs_scope())
        {
            return Ok(None);
        }
        let read = crate::retained_synthesis::collected_resources::jobs::from_original(primary)?;
        let projection = culprit_core::analysis::jobs::execution_projection(&read)?;
        Ok(Some(Self { original: primary, projection }))
    }
    pub fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::JobExecutions { input: 0, assessment: self.projection.assessment.clone() }
    }
    pub fn project(
        &self,
        description: &DerivedDiagnosisDescription,
        engine: RetainedAccess<'_>,
        budget: &mut OutputBudget,
    ) -> Result<Vec<DerivedChange>> {
        let database =
            self.original.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
        let mut positions = std::collections::BTreeMap::new();
        for (position, row) in self.original.records().iter().enumerate() {
            let TelemetryRecord::Operational(native) = &row.row().record else { return Err(locate_error!(invalid())) };
            if positions.insert((native.source.as_str(), native.key.as_str()), position).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        let mut changes = Vec::new();
        for event in &self.projection.events {
            let reference = &event.job_execution.as_ref().ok_or_else(|| locate_error!(invalid()))?.reference;
            let position = positions
                .get(&(reference.source.as_str(), reference.observation_key.as_str()))
                .copied()
                .ok_or_else(|| locate_error!(invalid()))?;
            let mut row = DerivedChange {
                analysis_id: description.analysis_id.clone(),
                database: database.clone(),
                display: description.display.clone(),
                change: event.clone(),
                inputs: vec![self.original.reference(position)?],
            };
            row.redact_for_grammar(engine.owner().grammar());
            budget.admit(&row)?;
            changes.push(row);
        }
        Ok(changes)
    }
}
