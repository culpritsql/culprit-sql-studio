//! Preserve the stored Agent envelope while binding its four original sources to the typed contract.
use super::{MssqlAgentJobsSnapshot, invalid};
use crate::{
    ObservationBody, Result,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::ids::SourceId;
use culprit_mssql::agent_jobs as lower;
use culprit_protocol::{CollectionSubject, Sample};
impl MssqlAgentJobsSnapshot {
    /// Construct the witness from the provider's observed authority, independently of the captured rows.
    pub fn bind_declared(
        &self,
        authority: lower::AgentAuthority,
        selected: Option<&CollectionSubject>,
    ) -> Result<lower::AgentWitness> {
        let read = lower::capture::AgentInventory {
            context: self.context.clone(),
            metadata: self.metadata.clone(),
            sources: self.sources.clone(),
            observations: self.observations.iter().map(sample).collect::<Result<_>>()?,
        };
        read.bind(authority, selected).map(|(_, witness)| witness)
    }
}

fn sample(value: &crate::Observation) -> Result<Sample<lower::AgentRow>> {
    if !value.is_valid() {
        return Err(invalid());
    }
    let (observed_at, row) = match &value.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentJob(point))) => {
            (point.observed_at.clone(), lower::AgentRow::Job(point.as_ref().clone()))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentStep(point))) => {
            (point.observed_at.clone(), lower::AgentRow::Step(point.as_ref().clone()))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(point))) => {
            (point.observed_at.clone(), lower::AgentRow::History(point.as_ref().clone()))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentContext(point))) => {
            (point.observed_at.clone(), lower::AgentRow::Context(point.as_ref().clone()))
        }
        _ => return Err(invalid()),
    };
    Ok(Sample { source: SourceId::parse(value.source.as_str())?, key: value.key.clone(), observed_at, row })
}
