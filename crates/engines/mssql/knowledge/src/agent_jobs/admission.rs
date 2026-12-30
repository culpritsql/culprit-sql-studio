//! One borrowed validation path for live Agent rows and partial reads of the original archive.
use super::{
    AgentPoint, AgentRow, AgentRows, CONTEXT, HISTORY, JOBS, MAX_ROWS, MssqlAgentAvailability, MssqlAgentContext,
    MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsMetadata, MssqlAgentStep, STEPS,
};
use crate::{
    authority::invalid,
    facts::snapshot::{FactIn, OwnRow},
};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::{NativeReadContext, own_rows::StoredRow};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub enum AgentRowRef<'a> {
    Job(&'a MssqlAgentJob),
    Step(&'a MssqlAgentStep),
    History(&'a MssqlAgentHistory),
    Context(&'a MssqlAgentContext),
}

impl<'a> From<&'a AgentRow> for AgentRowRef<'a> {
    fn from(row: &'a AgentRow) -> Self {
        match row {
            AgentRow::Job(point) => Self::Job(point),
            AgentRow::Step(point) => Self::Step(point),
            AgentRow::History(point) => Self::History(point),
            AgentRow::Context(point) => Self::Context(point),
        }
    }
}

impl<'a> AgentRowRef<'a> {
    pub(crate) fn point(self) -> &'a dyn AgentPoint {
        match self {
            Self::Job(point) => point,
            Self::Step(point) => point,
            Self::History(point) => point,
            Self::Context(point) => point,
        }
    }

    pub fn fits(self, metadata: &MssqlAgentJobsMetadata, source: &str, bounds: &ObservationBounds) -> bool {
        let point = self.point();
        metadata.availability == MssqlAgentAvailability::Supported
            && source == point.source()
            && bounds.contains(point.observed_at().as_str())
            && point.supported_by(metadata)
    }
}

pub struct AgentSampleRef<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub row: AgentRowRef<'a>,
}

/// Project an authenticated host row without copying the underlying job or history.
pub trait AgentObservation {
    fn agent_sample(&self) -> Option<AgentSampleRef<'_>>;
}

impl<Row: OwnRow> AgentObservation for Row {
    fn agent_sample(&self) -> Option<AgentSampleRef<'_>> {
        if !StoredRow::is_valid(self) {
            return None;
        }
        let sample = self.sample();
        let own: &FactIn<Row> = self.lend()?;
        Some(AgentSampleRef { source: sample.source.as_str(), key: sample.key, row: own.agent_row()? })
    }
}

pub type MssqlAgentJobsSnapshot<Row> = culprit_protocol::scheduler::SchedulerSnapshot<MssqlAgentJobsMetadata, Row>;

impl<Row: AgentObservation> culprit_protocol::scheduler::SchedulerMetadata<Row> for MssqlAgentJobsMetadata {
    fn accepts_snapshot(snapshot: &MssqlAgentJobsSnapshot<Row>, read_complete: bool) -> bool {
        let Some(records) = snapshot.sources.iter().try_fold(0u32, |sum, source| sum.checked_add(source.records))
        else {
            return false;
        };
        let samples = snapshot.observations.iter().map(AgentObservation::agent_sample);
        AgentRows::from_original(
            &snapshot.context,
            &snapshot.metadata,
            records,
            &snapshot.sources,
            read_complete,
            samples,
        )
        .is_ok()
    }
}

impl<'a> AgentRows<'a> {
    /// A partial read may retain fewer rows than the original. It cannot change which sources
    /// were available, introduce a second native identity, or borrow another Agent session.
    pub fn from_original(
        context: &NativeReadContext,
        metadata: &MssqlAgentJobsMetadata,
        records: u32,
        sources: &'a [StateSourceCoverage],
        read_complete: bool,
        samples: impl ExactSizeIterator<Item = Option<AgentSampleRef<'a>>>,
    ) -> Result<Self> {
        if samples.len() > MAX_ROWS as usize
            || !context.is_valid()
            || context.database_writable.is_some()
            || !metadata.matches_partition(&context.target, &context.partition)
            || !metadata.matches_sources(records, sources)
        {
            return invalid();
        }
        let Some(bounds) = ObservationBounds::new(&context.observed_from, &context.observed_until) else {
            return invalid();
        };
        let mut rows = Self { sources, jobs: vec![], steps: vec![], history: vec![], context: vec![] };
        let mut keys = BTreeSet::new();
        let mut jobs = BTreeSet::new();
        let mut steps = BTreeSet::new();
        let mut history = BTreeSet::new();
        let mut contexts = BTreeSet::new();
        for sample in samples {
            let Some(AgentSampleRef { source, key, row }) = sample else { return invalid() };
            if !row.fits(metadata, source, &bounds) || !keys.insert((source, key)) {
                return invalid();
            }
            let unique = match row {
                AgentRowRef::Job(point) => {
                    rows.jobs.push(point);
                    jobs.insert(point.job_id.as_str())
                }
                AgentRowRef::Step(point) => {
                    rows.steps.push(point);
                    steps.insert((point.job_id.as_str(), point.step_id.as_str()))
                }
                AgentRowRef::History(point) => {
                    rows.history.push(point);
                    history.insert(point.instance_id.as_str())
                }
                AgentRowRef::Context(point) => {
                    rows.context.push(point);
                    contexts.insert(point.bound)
                }
            };
            if !unique {
                return invalid();
            }
        }
        if !rows.context_matches_jobs() || !rows.matches_coverage(read_complete) {
            return invalid();
        }
        Ok(rows)
    }

    fn matches_coverage(&self, read_complete: bool) -> bool {
        self.sources.iter().all(|source| {
            let observed = match source.source.as_str() {
                JOBS => self.jobs.len(),
                STEPS => self.steps.len(),
                HISTORY => self.history.len(),
                CONTEXT => self.context.len(),
                _ => return false,
            };
            let original = source.records as usize;
            observed <= original && (!read_complete || observed == original)
        })
    }
}
