//! Every read of a ClickHouse server, for scans, captures and replay.
use culprit_model::{Result, Source, catalog_key, coverage::sources::FILE_LATENCY, error::DeclaredRight};
use serde::{Deserialize, de::DeserializeOwned};
use std::future::Future;

pub mod activity_minutes;
pub mod async_inserts;
mod capture;
pub mod catalog;
pub mod current_work;
pub(crate) mod declaration;
pub mod disk_space;
pub mod distributed_regressions;
pub mod distribution_queue;
pub mod execution;
pub mod execution_pressure;
pub mod failures;
mod health;
mod identity;
pub mod live;
pub(crate) mod logged;
pub mod merges;
pub mod mutations;
pub mod node_minutes;
pub mod node_statements;
mod parameters;
pub mod part_history;
pub mod part_limits;
pub mod part_minutes;
pub mod part_retention;
pub mod parts;
pub mod plan_comparison;
pub mod query_families;
pub mod query_log;
pub mod query_metrics;
mod reach;
mod recipes;
mod recorded_plans;
pub mod replicas;
pub mod replication_queue;
pub mod running_statements;
mod scan;
pub mod sending_stops;
pub mod shown;
mod validation;
pub mod view_events;
pub mod worker_executions;
pub mod worker_pool;
pub use activity_minutes::ActivityMinutes;
pub use capture::{ActivityFocus, ActivityFrame, Capture, CaptureReader, CaptureSelection, OperationalCapture};
pub use catalog::{Columns, Tables};
pub use current_work::Activity;
#[cfg(any(test, feature = "native-test-support"))]
pub use declaration::EXAMPLE_TIME;
pub use declaration::{AnySystemRow, Approval, Asked, Read, Recorded, SavedRead, SystemRow, Turn};
pub use health::CapturedRows;
pub use identity::server_version;
pub use live::{LiveProcess, LiveProcesses, LiveProcessesRead};
pub use parameters::{Identity, Parameters, Window, instant, parameter, parse_utc, profile_events};
pub use query_log::{ComparedPeriods, FamilyPeriods, HISTORY_WORDING, LogTimeline, WorkloadLog};
pub use reach::{Effort, Reach};
pub use recipes::{
    Availability, DECLARED_READS, HISTORY_MINUTES, IDENTITY_READS, Recipe, RecipeKind, SCAN_SOURCES, recipes,
};
pub use recorded_plans::sample_examples;
pub use scan::acquire;
pub use validation::{
    CheckedCapture, ClickHouseDataset, Operational, QualifiedOperationalPoint, ReadScope, check_operational,
    check_operational_header, operational_point_fits, operational_row_matches, qualify_operational,
};

/// Every read of a server. Nothing else names one.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            // A scan or a screen reads them, and no capture has their rows as they are.
            scan {
                crate::reads::catalog::Tables;
                crate::reads::catalog::Columns;
                crate::reads::query_log::WorkloadLog;
                crate::reads::query_log::LogTimeline;
                crate::reads::live::LiveProcesses;
            }
            // The poll reads the same list of requests as a screen, and has a fact of its own for one of them.
            poll {
                crate::reads::current_work::Activity;
            }
            // Captures save their rows, and ask for them in this order. Those that explain what the others found come last.
            // Each row is one kind of observation.
            saved {
                crate::reads::node_minutes::NodeMinutes => NodeMinute(crate::reads::node_minutes::ClickHouseNodeMinute);
                crate::reads::worker_pool::WorkerPool
                    => WorkerPoolWindow(crate::reads::worker_pool::ClickHouseWorkerPoolWindow);
                crate::reads::node_statements::NodeStatements
                    => NodeStatement(crate::reads::node_statements::ClickHouseNodeStatement);
                crate::reads::running_statements::RunningStatements
                    => RunningStatement(crate::reads::running_statements::ClickHouseRunningStatement);
                crate::reads::activity_minutes::ActivityMinutes
                    => ActivityMinute(crate::reads::activity_minutes::ClickHouseActivityMinute);
                crate::reads::disk_space::DiskSpace => DiskSpace(crate::reads::disk_space::ClickHouseDiskSpace);
                crate::reads::part_minutes::PartMinutes
                    => PartsMinute(crate::reads::part_minutes::ClickHousePartsMinute);
                crate::reads::failures::Failures => Failure(crate::reads::failures::ClickHouseFailure);
                crate::reads::parts::Parts => Parts(crate::reads::parts::ClickHouseParts);
                crate::reads::merges::Merges => Merge(crate::reads::merges::ClickHouseMerge);
                crate::reads::mutations::Mutations => Mutation(crate::reads::mutations::ClickHouseMutation);
                crate::reads::replicas::Replicas => Replica(crate::reads::replicas::ClickHouseReplica);
                crate::reads::replication_queue::ReplicationQueue
                    => ReplicationTask(crate::reads::replication_queue::ClickHouseReplicationTask);
                crate::reads::distribution_queue::DistributionQueue
                    => DistributedQueue(crate::reads::distribution_queue::ClickHouseDistributedQueue);
                crate::reads::async_inserts::AsyncInserts
                    => AsyncInsert(crate::reads::async_inserts::ClickHouseAsyncInsert);
                crate::reads::view_events::ViewEvents => ViewEvent(crate::reads::view_events::ClickHouseViewEvent);
                crate::reads::worker_executions::WorkerExecutions
                    => WorkerExecution(crate::reads::worker_executions::ClickHouseWorkerExecution);
                crate::reads::distributed_regressions::DistributedRegressions
                    => DistributedRegression(crate::reads::distributed_regressions::ClickHouseDistributedRegression);
                crate::reads::execution_pressure::ExecutionPressure
                    => ExecutionPressure(crate::reads::execution_pressure::ClickHouseExecutionPressure);
                crate::reads::part_limits::PartLimits => PartLimit(crate::reads::part_limits::ClickHousePartLimit);
                crate::reads::sending_stops::SendingStops
                    => SendingStop(crate::reads::sending_stops::ClickHouseSendingStop);
                crate::reads::query_families::QueryFamilies
                    => QueryFamily(crate::reads::query_families::ClickHouseQueryFamily);
                crate::reads::execution::RecordedExecution => Execution(crate::reads::execution::ClickHouseExecution);
                crate::reads::query_metrics::QueryMetrics
                    => QuerySample(crate::reads::query_metrics::ClickHouseQuerySample);
                crate::reads::part_history::PartHistory => PartEvent(crate::reads::part_history::ClickHousePartEvent);
                crate::reads::part_retention::PartRetention
                    => PartRetention(crate::reads::part_retention::ClickHousePartRetention);
                crate::reads::plan_comparison::PlanComparison
                    => PlanComparison(crate::reads::plan_comparison::ClickHousePlanComparison);
            }
            // Culprit computes such a row from those of a read, and saves it beside them.
            computed {
                NodePressure(crate::evidence::ClickHouseNodePressure) from crate::reads::node_minutes::NodeMinutes;
            }
        }
    };
}
pub(crate) use every_read;

/// A read with its place in the table. Only the table can write this.
pub trait DeclaredRead {
    /// What the server demands for it.
    const NEEDS: &'static [DeclaredRight];
    const READ: Read;
}

/// A read whose rows a capture saves.
pub trait DeclaredCapture: DeclaredRead {
    const SAVED: SavedRead;
}

macro_rules! declare_reads {
    (
        scan { $($scan:ty;)* }
        poll { $($poll:ty;)* }
        saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
        computed { $($computed:ident($($computed_row:ident)::+) from $of:ty;)* }
    ) => {
        declare_reads! { @scan $($scan)* $($poll)* }
        $(
            impl DeclaredRead for $read {
                const NEEDS: &'static [DeclaredRight] =
                    &[shown::declared(<$read as declaration::SystemRead>::RECIPE.statement.right)];
                const READ: Read = Read::of(&<$read as declaration::SystemRead>::RECIPE.statement, Self::NEEDS);
            }
            impl DeclaredCapture for $read {
                const SAVED: SavedRead = SavedRead::of::<$read>(<$read as DeclaredRead>::READ);
            }
        )*

        /// Every read whose rows a capture saves, in the order in which it sends them.
        pub const SAVED_READS: &[SavedRead] = &[$(<$read as DeclaredCapture>::SAVED),*];

        // The minute read also supplies the shared storage-latency source. It needs no additional query.
        pub const SOURCES: &[Source] = &[
            $(<$scan as DeclaredRead>::READ.source,)*
            $(<$read as DeclaredRead>::READ.source,)*
            DISK_TIMINGS,
        ];
    };
    (@scan $($scan:ty)*) => {$(
        impl DeclaredRead for $scan {
            const NEEDS: &'static [DeclaredRight] =
                &[shown::declared(<$scan as declaration::ScanRead>::RECIPE.right)];
            const READ: Read = Read::of(&<$scan as declaration::ScanRead>::RECIPE, Self::NEEDS);
        }
    )*};
}
every_read! { declare_reads }

pub const IDENTITY_SQL: &str = include_str!("reads/sql/identity.sql");
pub const SERVER_VERSION_SQL: &str = "/* culprit */ SELECT version() AS version";
pub const EDITOR_COLUMNS_SQL: &str = "/* culprit */ SELECT c.database, c.table, if(t.engine = 'View', 'VIEW', 'BASE TABLE'), c.name, c.type FROM system.columns AS c INNER JOIN system.tables AS t ON (t.database,t.name)=(c.database,c.table) WHERE c.database=currentDatabase() ORDER BY c.table,c.position";
pub const EDITOR_DATABASES_SQL: &str = "/* culprit */ SELECT name FROM system.databases ORDER BY name";

/// Everybody who may read `system.processes` sees the requests of all logins, unless a row policy hides them. Only the
/// plan says that without a further right: with such a policy it has a filter that nobody asked for.
pub const PROCESS_POLICY_SQL: &str = "/* culprit */ EXPLAIN PLAN json=1 SELECT user FROM system.processes";

/// Render the estimate command for a statement already admitted by the host.
pub fn explain_statement(statement: &str) -> String {
    format!("EXPLAIN PLAN json=1, indexes=1 {statement}")
}

/// ClickHouse 25.9+ accepts the pruning-plan HTTP output setting when explaining a query.
pub fn supports_pruning_plan_output(version: &str) -> bool {
    culprit_model::version_at_least(version, [25, 9, 0])
}

/// Whether a read may give up waiting for a locked table. On 23.8.4 that lets the statement that waits before it change
/// the table while another read still holds the lock. 24.8.14, 25.8.33, 26.8.36 and 26.11.5 keep it out. Older versions
/// than the first of these weren't tested, so they count as unsafe, and so does a version that isn't known.
pub fn can_give_up_a_lock(version: &str) -> bool {
    version.starts_with(|first: char| first.is_ascii_digit()) && culprit_model::version_at_least(version, [24, 8, 14])
}

/// One held native session. The provider owns dispatch, response limits, and settlement.
pub trait Session: Sync {
    fn endpoint_labels(&self) -> &str;
    fn profiled(&self) -> bool;
    fn remember_version(&self, version: &str);
    fn shutdown(&self) -> culprit_protocol::SourceShutdown;

    fn rows<T: DeserializeOwned>(
        &self,
        statement: &'static str,
        parameters: Parameters,
    ) -> impl Future<Output = Result<Vec<T>>> + Send {
        async move { decode_response(&self.query(statement, parameters, Reach::STATE).await?) }
    }

    fn query(
        &self,
        statement: &'static str,
        parameters: Parameters,
        reach: Reach,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// The session of a scan, which can give some of its statements one time together.
pub trait ScanSession: Session + Sized {
    /// The same session. All its statements together end after so long, and the first one starts the clock.
    fn within(&self, time: std::time::Duration) -> Self;
}

pub fn decode_response<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>> {
    #[derive(Deserialize)]
    struct Response<T> {
        data: Vec<T>,
    }

    let response: Response<T> = serde_json::from_slice(bytes).map_err(|_| invalid_response())?;
    Ok(response.data)
}

/// The answer of a read that no capture saves.
async fn query_rows<R: DeclaredRead + declaration::ScanRead>(
    session: &impl Session,
    parameters: Parameters,
) -> Result<Vec<R::Sent>> {
    decode_response(&session.query(R::READ.statements[0], parameters, R::READ.reach).await?)
}

/// The name by which the checks know the timings of the disks. They come with the minutes of the node's activity.
pub const DISK_TIMINGS: Source = Source {
    name: FILE_LATENCY,
    reads: catalog_key!("provider.clickhouse.source.disk_timings"),
    delivers: &[],
    needs: ActivityMinutes::READ.source.needs,
};

pub fn invalid_response() -> culprit_model::Error {
    culprit_model::Error::new(
        culprit_model::ErrorCode::QueryFailed,
        culprit_model::message!("provider.clickhouse.response"),
    )
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries =
    culprit_protocol::editor::EditorCatalogQueries {
        columns: EDITOR_COLUMNS_SQL,
        databases: EDITOR_DATABASES_SQL,
        supplemental: None,
    };

#[cfg(test)]
mod tests;
