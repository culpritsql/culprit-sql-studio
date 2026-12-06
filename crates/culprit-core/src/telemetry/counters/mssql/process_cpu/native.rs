//! Core binds completed CPU samples to the collected snapshot and its original stream.
use super::{
    MAX_MSSQL_CPU_OBSERVATIONS, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_SOURCE,
    MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_PROFILE_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlProcessCpuPoint,
    cpu_history_candidate, cpu_pool_candidate,
};
use crate::telemetry::MssqlDataset;
use crate::telemetry::{
    CollectionDescription, CollectionTarget, CounterNature, CounterUnit, SharedResourceKind, SnapshotDataset,
    SourcePartition,
};
use crate::{MeasurementScope, ResetMarker, source_id};
use culprit_model::valid_digest;

pub fn cpu_profile_header_is_valid(source: &CollectionDescription) -> bool {
    let Some(snapshot) = source.observation.snapshot() else { return false };
    let CollectionTarget::Shared(target) = &source.target else { return false };
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &source.partition else {
        return false;
    };
    let expected = [
        (source_id::PROCESSOR_TOPOLOGY, MAX_MSSQL_PROCESSOR_OBSERVATIONS),
        (MSSQL_CPU_POOLS_SOURCE, MAX_MSSQL_CPU_POOLS),
        (MSSQL_CPU_HISTORY_SOURCE, 1),
    ];
    snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)
        && source.source == MSSQL_CPU_PROFILE_SOURCE
        && snapshot.is_valid()
        && snapshot.records <= MAX_MSSQL_CPU_OBSERVATIONS
        && target.engine == crate::engine_ids::MSSQL
        && target.kind == SharedResourceKind::Instance
        && target == member
        && valid_digest(epoch)
        && snapshot.sources.len() == expected.len()
        && expected.iter().all(|(name, max)| {
            snapshot.sources.iter().filter(|source| source.source == *name && source.records <= *max).count() == 1
        })
}
pub fn cpu_profile_observation_fits(row: &crate::Observation, source: &CollectionDescription) -> bool {
    if !cpu_profile_header_is_valid(source) || !row.is_valid() {
        return false;
    }
    let Ok(context) = source.snapshot_read_context() else { return false };
    match &row.body {
        crate::ObservationBody::CounterSet(sample) if cpu_pool_candidate(sample) => {
            row.source == MSSQL_CPU_POOLS_SOURCE && MssqlCpuPoolPoint::from_original(sample, &context).is_ok()
        }
        crate::ObservationBody::CounterSet(sample) if cpu_history_candidate(sample) => {
            row.source == MSSQL_CPU_HISTORY_SOURCE && MssqlCpuHistoryPoint::from_original(sample, &context).is_ok()
        }
        crate::ObservationBody::CounterSet(sample) => {
            row.source == source_id::PROCESSOR_TOPOLOGY && MssqlProcessCpuPoint::from_original(sample, &context).is_ok()
        }
        crate::ObservationBody::CounterSample(counter) => {
            let name = match row.key.as_str() {
                "host-logical-processors" => "cpu_count",
                "visible-online-user-schedulers" => "online_schedulers",
                "visible-online-numa-nodes" => "numa_nodes",
                _ => return false,
            };
            row.source == source_id::PROCESSOR_TOPOLOGY
                && counter.key == row.key
                && counter.native_name == name
                && counter.native_object
                    == if name == "cpu_count" { "sys.dm_os_sys_info" } else { "sys.dm_os_schedulers" }
                && counter.native_instance.is_none()
                && counter.native_type.is_none()
                && counter.unit == CounterUnit::Count
                && counter.nature == CounterNature::Gauge
                && counter.scope == MeasurementScope::Server
                && counter.reset == ResetMarker::Unknown
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
