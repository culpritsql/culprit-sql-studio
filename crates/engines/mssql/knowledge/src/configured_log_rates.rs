//! Configured limits preserve the measured scope and original integer text.

use crate::resources::log_rates::ConfiguredLogRateRead;
use culprit_model::{Error, Metric, Result, SourceState, format, locate_error, t};

pub use culprit_mssql_portable::reports::capacity::{ConfiguredLogRateEntry, ConfiguredLogRateScope};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.configured_log_rates.title"));

pub type ConfiguredLogRateReport =
    culprit_mssql_portable::reports::capacity::ConfiguredLogRateReport<culprit_protocol::NativeReadContext>;

pub fn explain_for_namespace(
    read: &ConfiguredLogRateRead,
    comparison: culprit_model::time::Comparison,
    namespace_limitation: impl FnOnce() -> String,
) -> Result<ConfiguredLogRateReport> {
    use culprit_model::time::{Comparison, ComparisonReason};
    match comparison {
        Comparison::Compatible => explain(read, true),
        Comparison::Incompatible(ComparisonReason::UnknownIdentity) => explain(read, true).map(|mut report| {
            report.limitations.push(namespace_limitation());
            report
        }),
        _ => Err(locate_error!(Error::invalid(t!("view.configured_log_rates.invalid")))),
    }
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
        title: REPORT_TITLE.display(),
        summary: if point.is_some() {
            t!("view.configured_log_rates.summary.observed")
        } else {
            t!("view.configured_log_rates.summary.unavailable")
        },
        source_reason: (state == SourceState::Unavailable)
            .then(|| culprit_model::message!("view.configured_log_rates.unavailable").into()),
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
