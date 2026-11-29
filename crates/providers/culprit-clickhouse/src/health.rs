//! The desktop snapshot and the collector decode identical native records.
use crate::{
    client::{Client, invalid_response},
    identity::Identity,
    queries, sources,
    workload::Window,
};
use culprit_core::{Result, Source, telemetry::ClickHouseObservation as Fact};
use serde::de::DeserializeOwned;

#[derive(Clone, Copy)]
pub enum Read {
    NodeMinute,
    ActivityMinute,
    DiskSpace,
    PartsMinute,
    ViewEvents,
    Workers,
    DistributedRegressions,
    ExecutionPressure,
    Failures,
    Parts,
    Merges,
    Mutations,
    Replicas,
    Queue,
    DistributionQueue,
    AsyncInserts,
}
impl Read {
    pub const ALL: &[Self] = &[
        Self::NodeMinute,
        Self::ActivityMinute,
        Self::DiskSpace,
        Self::PartsMinute,
        Self::Failures,
        Self::Parts,
        Self::Merges,
        Self::Mutations,
        Self::Replicas,
        Self::Queue,
        Self::DistributionQueue,
        Self::AsyncInserts,
        Self::ViewEvents,
        Self::Workers,
        Self::DistributedRegressions,
        Self::ExecutionPressure,
    ];
    pub fn source(self) -> &'static Source {
        match self {
            Self::NodeMinute => &sources::NODE_MINUTES,
            Self::ActivityMinute => &sources::ACTIVITY_MINUTES,
            Self::DiskSpace => &sources::DISK_SPACE,
            Self::PartsMinute => &sources::PART_MINUTES,
            Self::ViewEvents => &sources::VIEW_EVENTS,
            Self::Workers => &sources::WORKER_EXECUTIONS,
            Self::DistributedRegressions => &sources::DISTRIBUTED_REGRESSIONS,
            Self::ExecutionPressure => &sources::EXECUTION_PRESSURE,
            Self::Failures => &sources::FAILURES,
            Self::Parts => &sources::PARTS,
            Self::Merges => &sources::MERGES,
            Self::Mutations => &sources::MUTATIONS,
            Self::Replicas => &sources::REPLICAS,
            Self::Queue => &sources::REPLICATION_QUEUE,
            Self::DistributionQueue => &sources::DISTRIBUTION_QUEUE,
            Self::AsyncInserts => &sources::ASYNC_INSERTS,
        }
    }
    pub async fn capture(self, client: &Client, identity: &Identity, window: &Window, limit: u32) -> Result<Capture> {
        let mut params = window.parameters(limit + 1);
        async fn collect<T: DeserializeOwned>(
            client: &Client,
            query: &'static str,
            params: crate::client::Parameters,
            wrap: fn(T) -> Fact,
        ) -> Result<Vec<Fact>> {
            Ok(client.rows(query, params).await?.into_iter().map(wrap).collect())
        }
        let mut rows = match self {
            Self::NodeMinute => collect(client, queries::NODE_MINUTES, params, Fact::NodeMinute).await?,
            Self::ActivityMinute => collect(client, queries::ACTIVITY_MINUTES, params, Fact::ActivityMinute).await?,
            Self::DiskSpace => collect(client, queries::DISK_SPACE, params, Fact::DiskSpace).await?,
            Self::PartsMinute => collect(client, queries::PART_MINUTES, params, Fact::PartsMinute).await?,
            Self::ViewEvents => {
                params.push(("slow_ms", culprit_core::telemetry::CLICKHOUSE_SLOW_VIEW_MS.to_string()));
                collect(client, queries::VIEW_EVENTS, params, Fact::ViewEvent).await?
            }
            Self::Workers => collect(client, queries::WORKER_EXECUTIONS, params, Fact::WorkerExecution).await?,
            Self::ExecutionPressure => {
                params.extend(queries::execution_pressure_parameters());
                collect(client, queries::EXECUTION_PRESSURE, params, Fact::ExecutionPressure).await?
            }
            Self::DistributedRegressions => {
                use culprit_core::telemetry::{
                    CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
                };
                params.extend([
                    ("min_runs", CLICKHOUSE_REGRESSION_MIN_RUNS.to_string()),
                    ("factor", CLICKHOUSE_REGRESSION_FACTOR.to_string()),
                    ("delta_ms", CLICKHOUSE_REGRESSION_DELTA_MS.to_string()),
                ]);
                collect(client, queries::DISTRIBUTED_REGRESSIONS, params, Fact::DistributedRegression).await?
            }
            Self::Failures => {
                params.push(queries::profile_events());
                collect(client, queries::FAILURES, params, Fact::Failure).await?
            }
            Self::Parts => collect(client, queries::ACTIVE_PARTS, params, Fact::Parts).await?,
            Self::Merges => collect(client, queries::MERGES, params, Fact::Merge).await?,
            Self::Mutations => collect(client, queries::MUTATIONS, params, Fact::Mutation).await?,
            Self::Replicas => collect(client, queries::REPLICAS, params, Fact::Replica).await?,
            Self::Queue => collect(client, queries::REPLICATION_QUEUE, params, Fact::ReplicationTask).await?,
            Self::DistributionQueue => {
                collect(client, queries::DISTRIBUTION_QUEUE, params, Fact::DistributedQueue).await?
            }
            Self::AsyncInserts => collect(client, queries::ASYNC_INSERTS, params, Fact::AsyncInsert).await?,
        };
        if rows.iter().any(|fact| {
            let key = fact.identity();
            !fact.is_valid()
                || key.qualifiers.get("node") != Some(&identity.node)
                || key.qualifiers.get("database") != Some(&identity.database)
        }) {
            return Err(invalid_response());
        }
        let complete = rows.len() <= limit as usize;
        rows.truncate(limit as usize);
        Ok(Capture { rows, complete })
    }
}
pub struct Capture {
    pub rows: Vec<Fact>,
    pub complete: bool,
}
