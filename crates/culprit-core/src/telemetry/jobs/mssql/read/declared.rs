//! Preserve the stored Agent envelope while binding its four original sources to the typed contract.
use super::{MssqlAgentJobsSnapshot, invalid};
use crate::Result;
use crate::telemetry::MSSQL_AGENT_JOBS_SOURCE;
use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact, mssql::read_contract},
};
use culprit_model::{UtcInstant, ids::SourceId, time::SourceContinuity};
use culprit_mssql::{agent_jobs as lower, declared_read::ReadRoute};
use culprit_protocol::CollectionSubject;
use culprit_protocol::{CapturedRead, CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};

impl MssqlAgentJobsSnapshot {
    /// Construct the witness from the provider's observed authority, independently of the captured rows.
    pub fn bind_declared(
        &self,
        authority: lower::AgentAuthority,
        selected: Option<&CollectionSubject>,
    ) -> Result<lower::AgentWitness> {
        let context = read_contract::context(&self.context)?;
        let route = if selected.is_some() { ReadRoute::Selected } else { ReadRoute::OptInScan };
        let selected = selected.map(read_contract::subject).transpose()?;
        let scope = lower::AgentScope { authority, metadata: self.metadata.clone() };
        let witness = lower::AgentWitness::bind(context.clone(), scope.clone(), route, selected.as_ref())?;
        let read = self.declared(context, scope)?;
        witness.rows(&read)?;
        Ok(witness)
    }

    fn declared(
        &self,
        context: culprit_protocol::NativeReadContext,
        scope: lower::AgentScope,
    ) -> Result<CapturedRead<lower::AgentJobs>> {
        let rows = self.observations.iter().map(sample).collect::<Result<Vec<_>>>()?;
        let records = u32::try_from(rows.len()).map_err(|_| invalid())?;
        Ok(CapturedReadFields {
            description: CollectionDescriptionFields {
                source: SourceId::parse(lower::JOBS)?,
                target: context.target,
                partition: context.partition,
                continuity: SourceContinuity::Unverified,
                scope,
                observation: ObservationFrame::Snapshot {
                    observed_from: UtcInstant::parse(&context.observed_from)?,
                    observed_until: UtcInstant::parse(&context.observed_until)?,
                    records,
                    sources: self.sources.clone(),
                },
            },
            read_complete: true,
            rows,
        })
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
