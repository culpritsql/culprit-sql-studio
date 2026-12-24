//! The configured limits of the log, as the server returned them.
use crate::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits, ConfiguredLogRateRead};
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::time::canonical_time;
use culprit_model::{Counter, DatabaseIdentity, GenericSection, SectionCell};
use culprit_protocol::{NativeReadContext, SourcePartition};

pub fn read() -> ConfiguredLogRateRead {
    let mut target = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
    target.incarnation = Some("logical-guid".into());
    ConfiguredLogRateRead {
        context: NativeReadContext {
            target: target.into(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        },
        source: StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false),
        observation: Some(Box::new(ConfiguredLogRateLimits {
            observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
            database_id: "7".into(),
            database_incarnation: "logical-guid".into(),
            workload_group_id: None,
            workload_group_bytes_per_second: Some(Counter::new(9_007_199_254_740_993)),
            resource_pool_bytes_per_second: Some(Counter::new(0)),
            instance_bytes_per_second: None,
        })),
    }
}

/// The limits of the workload group, the resource pool and the instance.
pub fn limits(report: &GenericSection) -> Vec<Option<String>> {
    let cells = report.body.entries.iter().map(|entry| entry.value("bytes_per_second").unwrap());
    cells.map(|cell| (*cell != SectionCell::Missing).then(|| cell.shown())).collect()
}
