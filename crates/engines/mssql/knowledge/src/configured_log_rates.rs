//! Configured limits preserve the measured scope and original integer text.

use crate::resources::log_rates::ConfiguredLogRateRead;
use culprit_model::{Error, Metric, Result, SourceState, format, locate_error, t};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ConfiguredLogRateScope {
    UserWorkloadGroup,
    UserResourcePool,
    DatabaseEngineInstance,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ConfiguredLogRateEntry {
    pub scope: ConfiguredLogRateScope,
    pub bytes_per_second: Option<String>,
    pub title: String,
    pub explanation: String,
    pub metric: Metric,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ConfiguredLogRateReport {
    pub context: NativeReadContext,
    pub source_state: SourceState,
    pub source_reason: Option<String>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub observed_at: Option<String>,
    pub workload_group_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ConfiguredLogRateEntry>,
}

pub fn explain(read: &ConfiguredLogRateRead, read_complete: bool) -> Result<ConfiguredLogRateReport> {
    if !read.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.configured_log_rates.invalid"))));
    }
    let point = read.observation.as_deref();
    let native_rows = read.source.records;
    let state = read.source.state;
    let qualified_local_owner = read.context.has_qualified_local_owner();
    let mut limitations = vec![
        t!("view.configured_log_rates.limit.configuration"),
        t!("view.configured_log_rates.limit.components"),
        t!("view.configured_log_rates.limit.scopes"),
        t!("view.configured_log_rates.limit.history"),
    ];
    if point.is_some_and(|point| point.workload_group_id.is_none()) || !qualified_local_owner {
        limitations.push(t!("view.configured_log_rates.limit.identity"));
    }
    if point.is_some_and(|point| point.observed_at.is_none()) {
        limitations.push(t!("view.configured_log_rates.limit.clock"));
    }
    if !read_complete || point.is_none() && native_rows != 0 || state == SourceState::Partial {
        limitations.push(t!("view.configured_log_rates.limit.partial"));
    }
    let entries = point
        .map(|point| {
            vec![
                entry(ConfiguredLogRateScope::UserWorkloadGroup, point.workload_group_bytes_per_second.as_deref()),
                entry(ConfiguredLogRateScope::UserResourcePool, point.resource_pool_bytes_per_second.as_deref()),
                entry(ConfiguredLogRateScope::DatabaseEngineInstance, point.instance_bytes_per_second.as_deref()),
            ]
        })
        .unwrap_or_default();

    Ok(ConfiguredLogRateReport {
        context: read.context.clone(),
        source_state: state,
        read_complete,
        native_rows,
        observed_rows: u32::from(point.is_some()),
        observed_at: point.and_then(|point| point.observed_at.clone()),
        workload_group_id: point.and_then(|point| point.workload_group_id.clone()),
        title: t!("view.configured_log_rates.title"),
        summary: if point.is_some() {
            t!("view.configured_log_rates.summary.observed")
        } else {
            t!("view.configured_log_rates.summary.unavailable")
        },
        source_reason: (state == SourceState::Unavailable).then(|| t!("view.configured_log_rates.unavailable")),
        limitations,
        entries,
    })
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
