//! Original Agent samples share one bounded instance or database read and metadata witness.
use super::{AgentAuthority, AgentJobs, AgentRow, AgentScope, AgentWitness, JOBS, MssqlAgentJobsMetadata};
use crate::{declared_read::ReadRoute, read_contract};
use culprit_model::{Result, SourceContinuity, StateSourceCoverage, UtcInstant, ids::SourceId};
use culprit_protocol::{
    CapturedRead, CollectionDescriptionFields, CollectionSubject, NativeReadContext, ObservationFrame, Sample,
};

impl AgentRow {
    pub fn into_sample(self) -> Result<Sample<Self>> {
        let key = match &self {
            Self::Job(row) => row.key(),
            Self::Step(row) => row.key(),
            Self::History(row) => row.key(),
            Self::Context(row) => row.key(),
        }?;
        let point = self.point();
        Ok(Sample {
            source: SourceId::parse(point.source())?,
            observed_at: point.observed_at().clone(),
            key,
            row: self,
        })
    }
}

#[derive(Clone, Debug)]
pub struct AgentInventory {
    pub context: NativeReadContext,
    pub metadata: MssqlAgentJobsMetadata,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<Sample<AgentRow>>,
}
impl AgentInventory {
    /// Retain the checked rows for publication and the original witness for the independent final recheck.
    pub fn bind(
        mut self,
        authority: AgentAuthority,
        selected: Option<&CollectionSubject>,
    ) -> Result<(Self, AgentWitness)> {
        let context = read_contract::context(&self.context)?;
        let route = if selected.is_some() { ReadRoute::Selected } else { ReadRoute::OptInScan };
        let selected = selected.map(read_contract::subject).transpose()?;
        let scope = AgentScope { authority, metadata: self.metadata.clone() };
        let witness = AgentWitness::bind(context.clone(), scope.clone(), route, selected.as_ref())?;
        let read = CapturedRead::<AgentJobs> {
            description: CollectionDescriptionFields {
                source: SourceId::parse(JOBS)?,
                target: context.target,
                partition: context.partition,
                continuity: SourceContinuity::Unverified,
                scope,
                observation: ObservationFrame::Snapshot {
                    observed_from: UtcInstant::parse(&context.observed_from)?,
                    observed_until: UtcInstant::parse(&context.observed_until)?,
                    records: u32::try_from(self.observations.len()).map_err(|_| crate::row::invalid_data())?,
                    sources: self.sources.clone(),
                },
            },
            read_complete: true,
            rows: self.observations,
        };
        witness.rows(&read)?;
        self.observations = read.rows;
        Ok((self, witness))
    }
}
