//! DocDB backfill counters keep their native units.

use culprit_model::{Counter, Metric, key, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct YsqlIndexBuildProgress {
    pub tuples_done: Option<String>,
    /// DocDB's backfill estimate is separate from PostgreSQL heap work and whole-command completion.
    pub tuples_total_estimate: Option<String>,
}

impl YsqlIndexBuildProgress {
    pub fn is_valid(&self) -> bool {
        [&self.tuples_done, &self.tuples_total_estimate]
            .into_iter()
            .flatten()
            .all(|value| Counter::parse(value).is_ok())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]

pub fn limitation() -> String {
    t!("view.maintenance_progress.limit.ysql")
}

pub fn explain_work(progress: &YsqlIndexBuildProgress) -> (String, Vec<Metric>) {
    let labels = [
        (key!("view.maintenance_progress.metric.ysql_done"), &progress.tuples_done),
        (key!("view.maintenance_progress.metric.ysql_estimate"), &progress.tuples_total_estimate),
    ];
    (t!("view.maintenance_progress.entry.ysql"), culprit_check_kit::request_work::counter_metrics(labels))
}
