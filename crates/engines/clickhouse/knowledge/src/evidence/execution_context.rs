use super::*;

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
}
impl ClickHouseViewEvent {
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
    pub fn postponement_summary(&self) -> String {
        self.postponement_message().render()
    }

    pub(crate) fn postponement_message(&self) -> culprit_model::i18n::Message {
        use culprit_model::i18n::MessageValue;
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
            task = MessageValue::private_engine_text(&self.task_type),
            entry = MessageValue::private_engine_text(&self.node_name),
            count = MessageValue::Count(self.num_postponed as f64),
            reason = reason
        )
    }
}

pub const CLICKHOUSE_REGRESSION_MIN_RUNS: u64 = 5;
pub const CLICKHOUSE_REGRESSION_FACTOR: f64 = 2.;
pub const CLICKHOUSE_REGRESSION_DELTA_MS: u64 = 1000;

/// Adjacent equal windows of successful coordinator executions, with exact terminal examples when retained.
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
    pub fn request(&self) -> ClickHouseRequestIdentity {
        self.witness(&self.example)
    }
    pub fn earlier_request(&self) -> Option<ClickHouseRequestIdentity> {
        self.earlier_example.as_ref().map(|example| self.witness(example))
    }
    pub(super) fn is_valid(&self) -> bool {
        const WINDOW_US: i64 = 15 * 60 * 1_000_000;
        self.family.parse::<u64>().is_ok()
            && self.from_us > 0
            && self.request().is_valid()
            && self.boundary_us.checked_sub(self.from_us) == Some(WINDOW_US)
            && self.until_us.checked_sub(self.boundary_us) == Some(WINDOW_US)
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
