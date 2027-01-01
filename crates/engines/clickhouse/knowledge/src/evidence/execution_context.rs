use super::*;
use culprit_check_kit::{incident_limit::Extent, work_comparison::WorkOfRuns};
use culprit_protocol::derived_diagnosis::responsibility::StatementPart;
use std::time::Duration;

pub const CLICKHOUSE_SLOW_VIEW_MS: u64 = 1000;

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
    pub(crate) fn more_time(&self) -> Extent {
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
    pub(crate) fn window(&self) -> TimeDelta {
        TimeDelta::microseconds(self.until_us.saturating_sub(self.boundary_us))
    }
    pub fn request(&self) -> ClickHouseRequestIdentity {
        self.witness(&self.example)
    }
    pub fn earlier_request(&self) -> Option<ClickHouseRequestIdentity> {
        self.earlier_example.as_ref().map(|example| self.witness(example))
    }
}
