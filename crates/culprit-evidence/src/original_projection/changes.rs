//! Bind interpreted changes to authenticated rows before applying the common disclosure and output budget.
use super::{
    ExportProjection, OriginalProjection, OriginalProjectionTypes, invalid, settings::Comparison,
    state::SnapshotEnvelope,
};
use culprit_model::{
    Result,
    dialect::grammar::GrammarProfile,
    events::ChangeEvent,
    locate_error,
    reports::jobs::{JobExecutionAssessment, JobExecutionProjection, NativeJobIdentity},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity, RetainedRecord,
    derived_diagnosis::{DerivedChange, DerivedChangeEvaluation, DerivedDiagnosisDescription},
    synthesis_output_budget::OutputBudget,
};
use std::collections::BTreeMap;

/// The job interpreter has already selected actual UTC events. Keep its assessment and the
/// original together so publication cannot use an identical job key on a different capture.
pub struct JobChanges<'a, Row: RetainedRecord, Identity> {
    original: &'a dyn OriginalProjection<ExportProjection<Row>>,
    assessment: JobExecutionAssessment,
    events: Vec<ChangeEvent<Identity>>,
}

impl<'a, Row: RetainedRecord, Identity> JobChanges<'a, Row, Identity> {
    pub fn from_primary<Time, Diagnostics>(
        primary: &'a dyn OriginalProjection<ExportProjection<Row>>,
        projection: JobExecutionProjection<Identity, Time, Diagnostics>,
    ) -> Self {
        Self { original: primary, assessment: projection.assessment, events: projection.events }
    }

    pub fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::JobExecutions { input: 0, assessment: self.assessment.clone() }
    }

    fn positions(&self) -> Result<BTreeMap<String, BTreeMap<String, usize>>> {
        let mut positions = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (position, row) in self.original.records().iter().enumerate() {
            let NativeRecordIdentity::Operational { source, key } = row.row().record.native_identity() else {
                return Err(locate_error!(invalid()));
            };
            if positions.entry(source).or_default().insert(key, position).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        Ok(positions)
    }
}

/// Each family binds its own evidence. Labels, disclosure, and admission are identical for every row.
pub struct ChangeRows<'a, Identity> {
    description: &'a DerivedDiagnosisDescription,
    grammar: &'a GrammarProfile,
    budget: &'a mut OutputBudget,
    rows: Vec<DerivedChange<Identity>>,
}

impl<'a, Identity: NativeJobIdentity> ChangeRows<'a, Identity> {
    pub fn new(
        description: &'a DerivedDiagnosisDescription,
        grammar: &'a GrammarProfile,
        budget: &'a mut OutputBudget,
    ) -> Self {
        Self { description, grammar, budget, rows: Vec::new() }
    }

    pub fn settings<D: OriginalProjectionTypes>(
        &mut self,
        comparison: &Comparison<'_, D>,
        database: Option<&IncidentDatabaseSelector>,
        events: impl IntoIterator<Item = ChangeEvent<Identity>>,
    ) -> Result<()> {
        for event in events {
            let inputs = comparison.references(event.object.as_deref())?;
            self.admit(database, event, inputs)?;
        }
        Ok(())
    }

    pub fn jobs<Row: RetainedRecord>(&mut self, jobs: JobChanges<'_, Row, Identity>) -> Result<()>
    where
        Row::Source: SnapshotEnvelope,
    {
        let database =
            jobs.original.source().target().database().map(IncidentDatabaseSelector::from_route).transpose()?;
        let positions = jobs.positions()?;
        for event in jobs.events {
            let reference = &event.job_execution.as_ref().ok_or_else(|| locate_error!(invalid()))?.reference;
            let position = positions
                .get(&reference.source)
                .and_then(|source| source.get(&reference.observation_key))
                .ok_or_else(|| locate_error!(invalid()))?;
            self.admit(database.as_ref(), event, vec![jobs.original.reference(*position)?])?;
        }
        Ok(())
    }

    pub fn replication(&mut self, event: ChangeEvent<Identity>, inputs: [DiagnosticEvidenceRef; 2]) -> Result<()> {
        // Gauges belong to the instance, member or channel even when routing used a database.
        self.admit(None, event, inputs.into())
    }

    fn admit(
        &mut self,
        database: Option<&IncidentDatabaseSelector>,
        change: ChangeEvent<Identity>,
        inputs: Vec<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let mut row = DerivedChange {
            analysis_id: self.description.analysis_id.clone(),
            database: database.cloned(),
            display: self.description.display.clone(),
            change,
            inputs,
        };
        row.redact_for_grammar(self.grammar);
        self.budget.admit(&row)?;
        self.rows.push(row);
        Ok(())
    }

    pub fn finish(self) -> Vec<DerivedChange<Identity>> {
        self.rows
    }
}
