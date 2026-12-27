//! What a read of the query history says about the statements of incidents that were seen before it.
use crate::evidence::{NativeProjection, NativeRange};
use crate::telemetry::TelemetryRecord;
use culprit_check_kit::recorded_statement::RecordedStatements;
use culprit_checks::{
    case::{find_in_history, is_news, waits_of_its_hour, with_later_history},
    query_ranking::recognize_statements,
};
use culprit_evidence::original_projection::window::history::index::HistoryInput;
use culprit_model::{
    Engine, Result,
    workload::{
        family::RecordedInterval,
        share::{RankedStatements, RecordedShare},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    blocking::{SeenWait, SeenWaits},
    derived_diagnosis::{DerivedCase, DerivedParticipants},
    query_definitions::{PlanDefinition, QueryDefinition, RecordedDefinitions},
    wait_semantics::WaitRules,
};
use std::cell::OnceCell;

pub struct LaterHistory<'a> {
    owner: Engine,
    engine: &'static dyn RecordedStatements,
    waits: &'static WaitRules,
    database: &'a str,
    original: &'a NativeProjection<'a>,
    queries: Vec<(&'a QueryDefinition, DiagnosticEvidenceRef)>,
    plans: Vec<(&'a PlanDefinition, DiagnosticEvidenceRef)>,
    /// What the statements of the hour did, for each population that the history keeps apart. Most reads need no answer.
    hours: OnceCell<Vec<RankedStatements>>,
}

impl<'a> LaterHistory<'a> {
    /// `None` if this isn't a read of the query history of one database, or if the engine records no statements.
    pub fn of(owner: Engine, original: &'a NativeProjection<'a>) -> Result<Option<Self>> {
        let source = original.source();
        let engine = crate::engines::builtin_analysis_policies().recorded_statements(owner);
        let (Some(_), Some(engine), Some(database)) = (source.query_history(), engine, source.target.database()) else {
            return Ok(None);
        };
        let (mut queries, mut plans) = (Vec::new(), Vec::new());
        for (position, row) in original.records().iter().enumerate() {
            match &row.row().record {
                TelemetryRecord::QueryDefinition(query) => queries.push((query, original.reference(position)?)),
                TelemetryRecord::PlanDefinition(plan) => plans.push((plan, original.reference(position)?)),
                _ => {}
            }
        }
        let (waits, database) = (crate::own_policies(&owner.id()).wait_rules, database.database.as_str());
        Ok(Some(Self { owner, engine, waits, database, original, queries, plans, hours: OnceCell::new() }))
    }

    /// Whether the case gets better with this read.
    pub fn says_more(&self, case: &DerivedCase) -> Result<bool> {
        Ok(self.improve(&case.participants).is_some() || is_news(case, &self.waits_of(case)?))
    }

    /// How much the statement of the case waited in the whole hour, if this is the hour in which somebody was seen waiting.
    pub fn waits_of(&self, case: &DerivedCase) -> Result<Vec<RecordedShare>> {
        if case.first_queries().is_empty() {
            return Ok(Vec::new());
        }
        let shares = self.hours()?.iter().map(|hour| waits_of_its_hour(case, hour, |native| self.waits.class(native)));
        let mut known = shares.filter(|shares| !shares.is_empty());
        // Nobody knows in which population the statement was seen, if it ran in several.
        Ok(known.next().filter(|_| known.next().is_none()).unwrap_or_default())
    }

    fn hours(&self) -> Result<&[RankedStatements]> {
        if let Some(hours) = self.hours.get() {
            return Ok(hours);
        }
        let history = HistoryInput::<NativeRange>::require(self.original)?.index(None)?;
        // Nobody looks at the plans here. A ranking would leave out a statement that did little of the work.
        let recognize = |interval: RecordedInterval<'_>| Some(recognize_statements(self.engine, interval));
        let populations = history.prepare(self.owner, |_| Ok(None), recognize)?;
        let mut hours = Vec::new();
        for population in populations {
            let workload = population?.workload;
            hours.extend(workload.and_then(|workload| workload.contributors));
        }
        Ok(self.hours.get_or_init(|| hours))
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
            capture: self.original.original(),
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
