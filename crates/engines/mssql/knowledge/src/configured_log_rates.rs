//! Configured limits preserve the measured scope and original integer text.

use culprit_model::{Metric, SourceState, format, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ConfiguredLogRateScope {
    UserWorkloadGroup,
    UserResourcePool,
    DatabaseEngineInstance,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ConfiguredLogRateEntry {
    pub scope: ConfiguredLogRateScope,
    pub bytes_per_second: Option<String>,
    pub title: String,
    pub explanation: String,
    pub metric: Metric,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]

pub struct PointReading<'a> {
    pub workload_group: Option<&'a str>,
    pub resource_pool: Option<&'a str>,
    pub instance: Option<&'a str>,
    pub workload_group_known: bool,
    pub clock_known: bool,
}

pub struct Explanation {
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ConfiguredLogRateEntry>,
    pub source_reason: Option<String>,
}

pub fn explain(
    point: Option<PointReading<'_>>,
    native_rows: u32,
    state: SourceState,
    read_complete: bool,
    qualified_local_owner: bool,
) -> Explanation {
    let point = point.as_ref();
    let mut limitations = vec![
        t!("view.configured_log_rates.limit.configuration"),
        t!("view.configured_log_rates.limit.components"),
        t!("view.configured_log_rates.limit.scopes"),
        t!("view.configured_log_rates.limit.history"),
    ];
    if point.is_some_and(|point| !point.workload_group_known) || !qualified_local_owner {
        limitations.push(t!("view.configured_log_rates.limit.identity"));
    }
    if point.is_some_and(|point| !point.clock_known) {
        limitations.push(t!("view.configured_log_rates.limit.clock"));
    }
    if !read_complete || point.is_none() && native_rows != 0 || state == SourceState::Partial {
        limitations.push(t!("view.configured_log_rates.limit.partial"));
    }
    let entries = point
        .map(|point| {
            vec![
                entry(ConfiguredLogRateScope::UserWorkloadGroup, point.workload_group),
                entry(ConfiguredLogRateScope::UserResourcePool, point.resource_pool),
                entry(ConfiguredLogRateScope::DatabaseEngineInstance, point.instance),
            ]
        })
        .unwrap_or_default();

    Explanation {
        title: t!("view.configured_log_rates.title"),
        summary: if point.is_some() {
            t!("view.configured_log_rates.summary.observed")
        } else {
            t!("view.configured_log_rates.summary.unavailable")
        },
        source_reason: (state == SourceState::Unavailable).then(|| t!("view.configured_log_rates.unavailable")),
        limitations,
        entries,
    }
}

fn entry(scope: ConfiguredLogRateScope, value: Option<&str>) -> ConfiguredLogRateEntry {
    let (title, explanation) = match scope {
        ConfiguredLogRateScope::UserWorkloadGroup => (
            t!("view.configured_log_rates.scope.workload_group"),
            t!("view.configured_log_rates.meaning.workload_group"),
        ),
        ConfiguredLogRateScope::UserResourcePool => {
            (t!("view.configured_log_rates.scope.resource_pool"), t!("view.configured_log_rates.meaning.resource_pool"))
        }
        ConfiguredLogRateScope::DatabaseEngineInstance => {
            (t!("view.configured_log_rates.scope.instance"), t!("view.configured_log_rates.meaning.instance"))
        }
    };
    let display = value
        .map(|value| t!("view.configured_log_rates.rate", value = format::digits(value.to_owned())))
        .unwrap_or_else(|| t!("view.configured_log_rates.unknown"));
    ConfiguredLogRateEntry {
        scope,
        bytes_per_second: value.map(str::to_owned),
        title,
        explanation,
        metric: Metric::text(t!("view.configured_log_rates.metric.limit"), display)
            .keyed("view.configured_log_rates.metric.limit"),
    }
}
