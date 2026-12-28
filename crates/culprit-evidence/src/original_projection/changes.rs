//! Bind interpreted changes to authenticated rows before applying the common disclosure.
use super::{
    OriginalProjection, SelectedOriginals, catalog::history::CatalogChanges, invalid, settings::Comparison,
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
    derived_diagnosis::{DerivedChange, DerivedChangeEvaluation, DerivedDiagnosisDescription, JUDGED_INPUT},
    replication_pressure::ReplicationSource,
};
use std::collections::BTreeMap;
mod replication;
use replication::ReplicationComparison;
pub use replication::preceding_replication;

/// A settings projection keeps its authenticated pair even if the interpreter observed no changes.
pub struct SettingChanges<'a, Row: RetainedRecord, Identity> {
    pub comparison: Comparison<'a, Row>,
    pub events: Vec<ChangeEvent<Identity>>,
}

enum ChangeInput<'a, Row: RetainedRecord, Identity> {
    Catalog(CatalogChanges<'a, Row, Identity>),
    Settings(SettingChanges<'a, Row, Identity>),
    Replication(ReplicationComparison<'a, Row>),
    Jobs(JobChanges<'a, Row, Identity>),
}

/// Evaluations and published rows walk the same ordered set of qualified originals.
pub struct ChangePlan<'a, Row: RetainedRecord, Identity> {
    inputs: Vec<ChangeInput<'a, Row, Identity>>,
}

impl<'a, Row: RetainedRecord, Identity: NativeJobIdentity> ChangePlan<'a, Row, Identity>
where
    Row::Source: SnapshotEnvelope + ReplicationSource<Record = Row>,
{
    pub fn select<Time, Diagnostics>(
        selection: &SelectedOriginals<'a, Row>,
        catalog: Option<CatalogChanges<'a, Row, Identity>>,
        settings: Option<SettingChanges<'a, Row, Identity>>,
        jobs: Option<JobExecutionProjection<Identity, Time, Diagnostics>>,
    ) -> Result<Self> {
        let mut inputs = Vec::new();
        if let Some(catalog) = catalog {
            inputs.push(ChangeInput::Catalog(catalog));
        }
        if let Some(settings) = settings {
            inputs.push(ChangeInput::Settings(settings));
        }
        if let Some(pair) = ReplicationComparison::select(selection)? {
            inputs.push(ChangeInput::Replication(pair));
        }
        if let Some(projection) = jobs {
            inputs.push(ChangeInput::Jobs(JobChanges {
                original: selection.primary(),
                assessment: projection.assessment,
                events: projection.events,
            }));
        }
        Ok(Self { inputs })
    }

    pub fn evaluations(&self) -> Vec<DerivedChangeEvaluation> {
        self.inputs
            .iter()
            .map(|input| match input {
                ChangeInput::Catalog(catalog) => catalog.evaluation(),
                ChangeInput::Settings(settings) => settings.comparison.evaluation(),
                ChangeInput::Replication(pair) => pair.evaluation(),
                ChangeInput::Jobs(jobs) => {
                    DerivedChangeEvaluation::JobExecutions { input: JUDGED_INPUT, assessment: jobs.assessment.clone() }
                }
            })
            .collect()
    }

    pub fn project(
        self,
        description: &DerivedDiagnosisDescription,
        grammar: &GrammarProfile,
    ) -> Result<Vec<DerivedChange<Identity>>> {
        let mut rows = ChangeRows { description, grammar, changes: Vec::new() };
        for input in self.inputs {
            match input {
                ChangeInput::Catalog(catalog) => rows.catalog(catalog)?,
                ChangeInput::Settings(settings) => rows.settings(settings)?,
                ChangeInput::Replication(pair) => pair.project(&mut rows)?,
                ChangeInput::Jobs(jobs) => rows.jobs(jobs)?,
            }
        }
        Ok(rows.changes)
    }
}

/// The job interpreter has already selected actual UTC events. Keep its assessment and the
/// original together so publication cannot use an identical job key on a different capture.
struct JobChanges<'a, Row: RetainedRecord, Identity> {
    original: &'a OriginalProjection<'a, Row>,
    assessment: JobExecutionAssessment,
    events: Vec<ChangeEvent<Identity>>,
}

impl<Row: RetainedRecord, Identity> JobChanges<'_, Row, Identity> {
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

/// Each family binds its own evidence. Labels and disclosure are identical for every row.
struct ChangeRows<'a, Identity> {
    description: &'a DerivedDiagnosisDescription,
    grammar: &'a GrammarProfile,
    changes: Vec<DerivedChange<Identity>>,
}

impl<Identity: NativeJobIdentity> ChangeRows<'_, Identity> {
    fn catalog<Row: RetainedRecord>(&mut self, changes: CatalogChanges<'_, Row, Identity>) -> Result<()>
    where
        Row::Source: SnapshotEnvelope,
    {
        let database = changes.pair.database()?;
        for (event, rows) in changes.events {
            self.admit(Some(&database), event, changes.pair.references(rows)?)?;
        }
        Ok(())
    }

    fn settings<Row: RetainedRecord>(&mut self, settings: SettingChanges<'_, Row, Identity>) -> Result<()>
    where
        Row::Source: SnapshotEnvelope,
    {
        let SettingChanges { comparison, events } = settings;
        let database = comparison.database()?;
        for event in events {
            let inputs = comparison.references(event.object.as_deref())?;
            self.admit(Some(&database), event, inputs)?;
        }
        Ok(())
    }

    fn jobs<Row: RetainedRecord>(&mut self, jobs: JobChanges<'_, Row, Identity>) -> Result<()>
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
        self.changes.push(row);
        Ok(())
    }
}
