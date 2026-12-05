//! SQL Server provider incident classification, replication movement, and recovery checks.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::MSSQL;

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    let (
        ProviderIncidentSource::AgentJobs,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
            run,
        ))),
    ) = (family, &row.body)
    else {
        return None;
    };
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata })),
    } = &header.observation
    else {
        return None;
    };
    if !metadata.accepts(snapshot, row) || row.key != run.key().ok()? || run.step_id != "0" || run.run_status != 0 {
        return None;
    }
    Some(ProviderIncident::AgentJobFailed { job: run.job_id.clone(), run: run.instance_id.clone() })
}

pub(super) fn classify_engine_snapshot(source: &CollectionDescription) -> Option<ProviderIncidentSource> {
    match &source.observation {
        SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata })),
        } if metadata.matches_source(source, snapshot) => Some(ProviderIncidentSource::AgentJobs),
        _ => None,
    }
}
