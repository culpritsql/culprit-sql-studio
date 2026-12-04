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
        crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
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

pub(super) fn observes_healthy_replication(family: ProviderIncidentSource, row: &ReplicationObservation) -> bool {
    matches!(
        (family, &row.fact),
        (
            ProviderIncidentSource::AvailabilityGroups,
            ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::AvailabilityGroup(point)
            ))
        ) if row.source == "availability-group-state"
            && point.is_local == Some(true)
            && point.progress.is_suspended == Some(false)
    )
}

pub(super) fn replication_incident_from_record(
    family: ProviderIncidentSource,
    row: &ReplicationObservation,
) -> Option<ReplicationIncident> {
    let (
        ProviderIncidentSource::AvailabilityGroups,
        ReplicationFact::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AvailabilityGroup(point))),
    ) = (family, &row.fact)
    else {
        return None;
    };
    (row.source == "availability-group-state"
        && point.is_local == Some(true)
        && point.progress.is_suspended == Some(true))
    .then(|| ReplicationIncident::MovementSuspended {
        group: point.group_id.clone(),
        database: point.group_database_id.clone(),
        replica: point.replica_id.clone(),
        reason: point.progress.native_suspend_reason.clone(),
    })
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
