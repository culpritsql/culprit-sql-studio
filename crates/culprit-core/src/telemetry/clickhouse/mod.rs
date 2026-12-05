//! ClickHouse evidence comes from its declared reads. Core binds it to the saved unions.
use super::*;

pub use culprit_clickhouse_knowledge::evidence::{
    CLICKHOUSE_INCIDENT_SOURCES, CLICKHOUSE_MAX_PLAN_NODES, CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE,
    CLICKHOUSE_PART_CONTEXT_US, CLICKHOUSE_PART_RETENTION_SOURCE, CLICKHOUSE_PLAN_COMPARISON_SOURCE,
    CLICKHOUSE_PRESSURE_SOURCE, CLICKHOUSE_PRESSURE_WINDOW_MINUTES, CLICKHOUSE_PROFILE_EVENTS,
    CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
    CLICKHOUSE_SLOW_VIEW_MS, CLICKHOUSE_WORKER_POOL_MINUTES, CLICKHOUSE_WORKER_POOL_SOURCE, ClickHouseActivityMinute,
    ClickHouseAsyncInsert, ClickHouseDiskSpace, ClickHouseDistributedQueue, ClickHouseDistributedRegression,
    ClickHouseExecution, ClickHouseExecutionPressure, ClickHouseFailure, ClickHouseIncident, ClickHouseInsertFailures,
    ClickHouseInvestigation, ClickHouseMerge, ClickHouseMutation, ClickHouseNodeMinute, ClickHouseNodePressure,
    ClickHouseObservation, ClickHouseOperatorShape, ClickHousePartEvent, ClickHousePartRetention, ClickHouseParts,
    ClickHousePartsMinute, ClickHousePlanComparison, ClickHousePopulation, ClickHousePostponement,
    ClickHousePressureEvent, ClickHousePressureMetric, ClickHouseQueryFamily, ClickHouseQueryResources,
    ClickHouseQuerySample, ClickHouseReplica, ClickHouseReplicationTask, ClickHouseRequestIdentity,
    ClickHouseViewEvent, ClickHouseWorkerExecution, ClickHouseWorkerPoolMinute, ClickHouseWorkerPoolWindow,
    MIN_PRESSURE_EXECUTION_MS, OBSERVATION_SOURCES, clickhouse_profile_events, identity_key,
    is_clickhouse_operational_source, valid_clickhouse_endpoint,
};

mod validation;

pub(crate) use validation::{
    check_capture, checked_observation, checked_rows, point_fits, protocol_partition, qualify_captured_observations,
};
pub(crate) use validation::{check_header as clickhouse_capture_header, check_record as clickhouse_capture_record};

#[cfg(test)]
mod tests;

/// Construct a Core selection from the native focus without making knowledge depend on the union.
pub trait ClickHouseInvestigationSelection {
    fn selection(&self) -> CollectionSelection;
}

impl ClickHouseInvestigationSelection for ClickHouseInvestigation {
    fn selection(&self) -> CollectionSelection {
        crate::facts::clickhouse::investigation_selection(self.clone())
    }
}

impl TelemetryRecord {
    pub fn clickhouse_observation(&self) -> Option<&ClickHouseObservation> {
        let Self::Operational(row) = self else { return None };
        match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
                crate::facts::ClickhouseFact::Observation(point),
            )) => Some(point),
            _ => None,
        }
    }
}
