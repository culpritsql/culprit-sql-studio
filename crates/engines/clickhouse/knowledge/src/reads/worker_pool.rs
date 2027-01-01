//! How long jobs waited for the server's own pool of threads, in the last five minutes.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, HEALTH, MEASURED, Question, ReadBy, Recipe, RowTime, SentRow, Servers, Statement, SystemRead,
        SystemRow, Turn, whole_time,
    },
};
use crate::evidence::{CLICKHOUSE_WORKER_POOL_MINUTES, closed_minute};
use culprit_model::{NativeIdentity, Result, catalog_key, coverage::WhyPartial, hide_secrets, redact::HiddenValues};
use culprit_protocol::{CollectionStop, declared_reads::Texts};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct WorkerPool;

impl SystemRead for WorkerPool {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.metric_log.global-worker-queue",
            words: Some(catalog_key!("provider.clickhouse.source.worker_pool_window")),
            delivers: &[],
            right: "SELECT ON system.metric_log",
            sql: &[include_str!("sql/worker_pool_window.sql")],
            max_rows: 1,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::NodeHealth],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: since_the_server_started,
        binds: |_, _| Ok(vec![("minutes", CLICKHOUSE_WORKER_POOL_MINUTES.to_string())]),
    };
    type Sent = ClickHouseWorkerPoolMinute;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"minute":1767322740,"wait_us":60000000,"scheduled_jobs":180,"intervals":59},
        {"minute":1767322800,"wait_us":60000000,"scheduled_jobs":200,"intervals":60},
        {"minute":1767322860,"wait_us":60000000,"scheduled_jobs":210,"intervals":60},
        {"minute":1767322920,"wait_us":70000000,"scheduled_jobs":190,"intervals":60},
        {"minute":1767322980,"wait_us":80000000,"scheduled_jobs":220,"intervals":60}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "minute": 1767322980, "wait_us": 80000000, "scheduled_jobs": 220 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerPoolMinute {
    pub minute: i64,
    /// Sum of queue-wait deltas whose two native sampling instants fell inside this minute.
    pub wait_us: u64,
    pub scheduled_jobs: u64,
    pub intervals: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerPoolWindow {
    pub node: String,
    pub until_minute: i64,
    pub minutes: Vec<ClickHouseWorkerPoolMinute>,
}

impl SystemRow for ClickHouseWorkerPoolWindow {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheNode(|row, from, _| row.fits_capture(from));
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-worker-pool-window-v1")
            .qualified("node", &self.node)
            .qualified("until", self.until_minute.to_string())
    }

    fn is_valid(&self) -> bool {
        closed_minute(self.until_minute)
            && !self.minutes.is_empty()
            && self.minutes.len() <= CLICKHOUSE_WORKER_POOL_MINUTES
            && self.minutes.windows(2).all(|pair| pair[0].minute < pair[1].minute)
            && self.minutes.iter().all(|point| {
                closed_minute(point.minute)
                    && (self.until_minute - CLICKHOUSE_WORKER_POOL_MINUTES as i64 * 60..self.until_minute)
                        .contains(&point.minute)
                    && point.intervals > 0
            })
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node]);
    }
}

/// The window must fit inside the lifetime of the server. Before that, its first minutes would count as quiet ones.
fn since_the_server_started(asked: &Asked<'_>) -> Question {
    let now = asked.window.end.timestamp();
    let since = until_minute(asked) - CLICKHOUSE_WORKER_POOL_MINUTES as i64 * 60;
    if since < now - i64::from(asked.owner.uptime_s) + 1 {
        return Question::Skipped(CollectionStop::SourceNotReady);
    }
    whole_time(asked)
}

fn until_minute(asked: &Asked<'_>) -> i64 {
    asked.window.end.timestamp().div_euclid(60) * 60
}

/// All minutes together are one row, because only a wait in each of them is a trouble.
impl SentRow for ClickHouseWorkerPoolMinute {
    type Row = ClickHouseWorkerPoolWindow;

    fn rows(minutes: Vec<Self>, asked: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        if minutes.is_empty() {
            return Ok(Answer { part: Some(WhyPartial::LeftOut), ..Answer::of(vec![]) });
        }
        let node = asked.owner.node.clone();
        let window = ClickHouseWorkerPoolWindow { node, until_minute: until_minute(asked), minutes };
        let part = (!window.complete()).then_some(WhyPartial::LeftOut);
        Ok(Answer { part, ..Answer::of(vec![window]) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{HISTORY_MINUTES, Identity, tests::fixture};

    #[test]
    fn a_server_that_started_a_moment_ago_is_not_asked_yet() {
        let started = |uptime_s| {
            let owner = Identity { uptime_s, ..fixture() };
            let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
            matches!(
                since_the_server_started(&Asked::about(&owner, &window, "")),
                Question::Skipped(CollectionStop::SourceNotReady)
            )
        };
        // The capture begins with a minute, so the five minutes before it are 300 seconds.
        assert_eq!([started(300), started(301)], [true, false]);
    }
}
