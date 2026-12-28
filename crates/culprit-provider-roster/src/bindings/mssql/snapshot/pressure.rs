//! Attach what a SQL Server scan read about pressure: counters, memory grants, waiting requests and replication.
use crate::mssql::{
    captures::{bind_execution_grant, bind_replica},
    telemetry::{
        CollectionDescription, NativeDataset, ReplicationSnapshot, RequestMemorySnapshot, SnapshotDataset,
        SourceObservation, StateSnapshotDescription, StatementGrantSnapshot,
    },
};
use culprit_core::{Pressure, waits::PressureNative};
use culprit_mssql::{
    plan_cache::grants::StatementGrantRead, request_work::memory::NativeRequestMemory,
    resources::scan_pressure::PressureReadings,
};
use culprit_mssql_portable::capture::MssqlDataset;

pub(super) fn bind_pressure(readings: PressureReadings) -> Pressure {
    Pressure {
        base: readings.base,
        native: PressureNative {
            resource_counters: readings.resource_counters,
            wait_counters: readings.wait_counters.map(|read| Box::new(read.bind())),
            replication: readings.replication.map(|read| {
                Box::new(ReplicationSnapshot {
                    context: read.context.into(),
                    sources: read.sources,
                    observations: read.observations.into_iter().map(bind_replica).collect(),
                })
            }),
            ..Default::default()
        },
    }
}

pub(super) fn bind_request_memory(read: NativeRequestMemory) -> RequestMemorySnapshot {
    RequestMemorySnapshot {
        context: read.context,
        source: read.source,
        observed_at: read.observed_at,
        observations: read.observations.into_iter().map(bind_execution_grant).collect(),
    }
}

pub(super) fn bind_statement_grants(read: StatementGrantRead) -> StatementGrantSnapshot {
    let context = read.context;
    StatementGrantSnapshot {
        capture: read.capture,
        description: CollectionDescription::of_read(
            context.target,
            context.partition,
            read.coverage.source.clone(),
            SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: read.coverage.records,
                sources: vec![read.coverage],
            }),
        ),
        observations: read.observations,
    }
}

#[cfg(test)]
mod tests;
