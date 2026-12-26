//! What a read of the query history says about the statements of incidents that were seen before it.
use crate::evidence::NativeProjection;
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_check_kit::recorded_statement::RecordedStatements;
use culprit_checks::case::{find_in_history, with_later_history};
use culprit_model::{Engine, Result};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef,
    blocking::{SeenWait, SeenWaits},
    derived_diagnosis::DerivedParticipants,
    query_definitions::{PlanDefinition, QueryDefinition, RecordedDefinitions},
};

pub struct LaterHistory<'a> {
    engine: &'static dyn RecordedStatements,
    database: &'a str,
    capture: &'a DiagnosticCaptureRef,
    queries: Vec<(&'a QueryDefinition, DiagnosticEvidenceRef)>,
    plans: Vec<(&'a PlanDefinition, DiagnosticEvidenceRef)>,
}

impl<'a> LaterHistory<'a> {
    /// The same for a capture whose rows are read already.
    pub fn of(engine: Engine, original: &'a NativeProjection<'a>) -> Result<Option<Self>> {
        let rows = original.records().iter().enumerate();
        let rows = rows.map(|(position, row)| Ok((&row.row().record, original.reference(position)?)));
        Ok(Self::new(engine, original.source(), original.original(), rows.collect::<Result<Vec<_>>>()?))
    }

    /// `None` if this isn't a read of the query history of one database, or if the engine records no statements.
    pub fn new(
        engine: Engine,
        source: &'a CollectionDescription,
        capture: &'a DiagnosticCaptureRef,
        rows: impl IntoIterator<Item = (&'a TelemetryRecord, DiagnosticEvidenceRef)>,
    ) -> Option<Self> {
        source.query_history()?;
        let engine = crate::engines::builtin_analysis_policies().recorded_statements(engine)?;
        let database = &source.target.database()?.database;
        let (mut queries, mut plans) = (Vec::new(), Vec::new());
        for (record, receipt) in rows {
            match record {
                TelemetryRecord::QueryDefinition(query) => queries.push((query, receipt)),
                TelemetryRecord::PlanDefinition(plan) => plans.push((plan, receipt)),
                _ => {}
            }
        }
        Some(Self { engine, database, capture, queries, plans })
    }

    /// The short waits in which this read knows the statement of somebody who took part, with what it says about them.
    pub fn recognize(&self, polls: &[SeenWaits]) -> Vec<SeenWait> {
        let kept = polls.iter().flat_map(|page| &page.kept);
        let known = kept.filter_map(|wait| Some(SeenWait { taken: self.improve(&wait.taken)?, ..wait.clone() }));
        known.collect()
    }

    /// The case with what this read adds to it. `None` if that is nothing new.
    pub fn improve(&self, case: &DerivedParticipants) -> Option<DerivedParticipants> {
        let recorded = RecordedDefinitions {
            database: self.database,
            capture: self.capture,
            queries: &self.queries,
            plans: &self.plans,
            // An interval has only what ran in it.
            complete: false,
        };
        with_later_history(case, |participant, statement| {
            find_in_history(self.engine, participant, statement, &recorded)
        })
    }
}
