use super::*;
use culprit_check_kit::{incident_limit::Extent, work_comparison::WorkOfRuns};
use culprit_protocol::derived_diagnosis::responsibility::StatementPart;
use std::time::Duration;

pub const CLICKHOUSE_SLOW_VIEW_MS: u64 = 1000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseQuerySample {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub sampled_us: i64,
    pub memory_usage: u64,
    pub peak_memory_usage: u64,
    pub sort_spills: u64,
    pub aggregation_spills: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseViewEvent {
    pub node: String,
    pub database: String,
    pub view_name: String,
    pub view_target: String,
    pub initial_query_id: String,
    pub ended_us: i64,
    pub view_duration_ms: u64,
    pub outcome: String,
    pub exception_code: i32,
    pub read_rows: u64,
    pub written_rows: u64,
    /// The processor time of the view alone. The log leaves out what nobody counted.
    pub cpu_us: Option<u64>,
}
impl ClickHouseViewEvent {
    /// Whether it computed for at least half of its time. Otherwise it waited, and the log doesn't say for what.
    pub(super) fn did_the_work(&self) -> bool {
        self.cpu_us.is_some_and(|cpu| cpu / 1_000 >= self.view_duration_ms / 2)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.ended_us > 0
            && valid_key(&self.view_name)
            && valid_key(&self.initial_query_id)
            && self.view_name.starts_with(&format!("{}.", self.database))
            && match self.outcome.as_str() {
                "QueryFinish" => self.exception_code == 0 && self.view_duration_ms >= CLICKHOUSE_SLOW_VIEW_MS,
                "ExceptionBeforeStart" | "ExceptionWhileProcessing" => self.exception_code > 0,
                _ => false,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerExecution {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub initial_query_id: String,
    pub initial_started_us: i64,
    pub started_us: i64,
    pub ended_us: i64,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub memory_usage: u64,
    pub exception_code: u32,
}
impl ClickHouseWorkerExecution {
    pub fn belongs_to(&self, request: &ClickHouseRequestIdentity) -> bool {
        self.database == request.database
            && self.initial_query_id == request.query_id
            && self.initial_started_us == request.started_us
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHousePostponement {
    RetryBackoff,
    ConflictingPart,
    MergesPaused,
    Dependency,
    Other,
}

impl ClickHouseReplica {
    pub(crate) fn matches_postponement(&self, task: &ClickHouseReplicationTask) -> bool {
        task.num_postponed >= 2
            && task.created_seconds > 0
            && task.node == self.node
            && task.database == self.database
            && task.table == self.table
            && task.replica_name == self.replica_name
    }

    pub fn oldest_postponement<'a>(
        &self,
        points: impl Iterator<Item = &'a ClickHouseObservation>,
    ) -> Option<&'a ClickHouseReplicationTask> {
        points
            .filter_map(|point| match point {
                ClickHouseObservation::ReplicationTask(task) if self.matches_postponement(task) => Some(task),
                _ => None,
            })
            .min_by_key(|task| (task.created_seconds, &task.node_name))
    }
}
impl ClickHouseReplicationTask {
    pub(crate) fn postponement_message(&self) -> culprit_model::i18n::Message {
        let reason = match self.postpone_reason {
            Some(ClickHousePostponement::RetryBackoff) => culprit_model::message!("provider.clickhouse.postpone.retry"),
            Some(ClickHousePostponement::ConflictingPart) => {
                culprit_model::message!("provider.clickhouse.postpone.conflict")
            }
            Some(ClickHousePostponement::MergesPaused) => {
                culprit_model::message!("provider.clickhouse.postpone.paused")
            }
            Some(ClickHousePostponement::Dependency) => {
                culprit_model::message!("provider.clickhouse.postpone.dependency")
            }
            _ => culprit_model::message!("provider.clickhouse.postpone.unknown"),
        };
        culprit_model::message!(
            "provider.clickhouse.postpone.task",
            task = self.task_type.as_str(),
            entry = self.node_name.as_str(),
            count = self.num_postponed,
            reason = reason
        )
    }
}

pub const CLICKHOUSE_REGRESSION_MIN_RUNS: u64 = 5;
pub const CLICKHOUSE_REGRESSION_FACTOR: f64 = 2.;
pub const CLICKHOUSE_REGRESSION_DELTA_MS: u64 = 1000;

/// Adjacent equal windows of successful coordinator executions, with exact terminal examples when retained. They are
/// `CLICKHOUSE_RECENT_WINDOW` long, or shorter where the log had too much for one read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDistributedRegression {
    pub node: String,
    pub database: String,
    pub family: String,
    pub from_us: i64,
    pub boundary_us: i64,
    pub until_us: i64,
    pub earlier_runs: u64,
    pub recent_runs: u64,
    pub earlier_ms: u64,
    pub recent_ms: u64,
    /// What all servers of the query read for these runs. Each of them tells the one that asked.
    pub earlier_rows: u64,
    pub recent_rows: u64,
    pub example: (String, i64, i64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier_example: Option<(String, i64, i64)>,
}
impl ClickHouseDistributedRegression {
    fn witness(&self, (query_id, started_us, ended_us): &(String, i64, i64)) -> ClickHouseRequestIdentity {
        ClickHouseRequestIdentity {
            node: self.node.clone(),
            database: self.database.clone(),
            query_id: query_id.clone(),
            started_us: *started_us,
            ended_us: *ended_us,
        }
    }
    /// How much more time the later runs took than as many of the earlier ones. Shorter windows show no more than that, so
    /// they need as much of it as the usual ones.
    pub(super) fn more_time(&self) -> Extent {
        let usual = self.earlier_ms as f64 / self.earlier_runs as f64 * self.recent_runs as f64;
        let more = Duration::from_secs_f64((self.recent_ms as f64 - usual).max(0.0) / 1_000.0);
        let window = self.window().max(CLICKHOUSE_RECENT_WINDOW).to_std().unwrap_or_default();
        Extent::more_in_an_hour(more, window)
    }
    /// Whether the later runs took longer because each read more rows. The log of the server that asked has no processor
    /// time of the others, and doesn't say which of them was slow.
    pub(super) fn part_of_the_query(&self) -> Option<StatementPart> {
        let work = |runs: u64, ms: u64, rows: u64| WorkOfRuns {
            runs: runs as f64,
            elapsed_ms: ms as f64,
            locks_ms: None,
            cpu_ms: None,
            rows_read: Some(rows as f64),
            spills: None,
        };
        let [from, until] = [self.boundary_us, self.until_us].map(DateTime::from_timestamp_micros);
        let slow = ObservationBounds::new(&from?.to_rfc3339(), &until?.to_rfc3339())?;
        let usual = work(self.earlier_runs, self.earlier_ms, self.earlier_rows);
        work(self.recent_runs, self.recent_ms, self.recent_rows).why_slower(&usual, slow)
    }

    /// How long each of the two windows is.
    pub(super) fn window(&self) -> TimeDelta {
        TimeDelta::microseconds(self.until_us.saturating_sub(self.boundary_us))
    }
    pub fn request(&self) -> ClickHouseRequestIdentity {
        self.witness(&self.example)
    }
    pub fn earlier_request(&self) -> Option<ClickHouseRequestIdentity> {
        self.earlier_example.as_ref().map(|example| self.witness(example))
    }
    pub(super) fn is_valid(&self) -> bool {
        self.family.parse::<u64>().is_ok()
            && self.from_us > 0
            && self.request().is_valid()
            && self.boundary_us > self.from_us
            && self.boundary_us.checked_sub(self.from_us) == self.until_us.checked_sub(self.boundary_us)
            && self.window() <= CLICKHOUSE_RECENT_WINDOW
            && (self.boundary_us..self.until_us).contains(&self.example.2)
            && self
                .earlier_request()
                .is_none_or(|prior| prior.is_valid() && (self.from_us..self.boundary_us).contains(&prior.ended_us))
            && self.earlier_runs >= CLICKHOUSE_REGRESSION_MIN_RUNS
            && self.recent_runs >= CLICKHOUSE_REGRESSION_MIN_RUNS
            && {
                let earlier = self.earlier_ms as f64 / self.earlier_runs as f64;
                let recent = self.recent_ms as f64 / self.recent_runs as f64;
                recent >= (earlier * CLICKHOUSE_REGRESSION_FACTOR).max(earlier + CLICKHOUSE_REGRESSION_DELTA_MS as f64)
            }
    }
}
