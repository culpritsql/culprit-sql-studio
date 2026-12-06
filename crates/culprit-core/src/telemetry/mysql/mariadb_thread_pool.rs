//! Exact group gauges reported by MariaDB's Unix thread pool.
use super::ObservationBody;
use crate::MeasurementScope;
use crate::telemetry::{CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet, TelemetryRecord};
use crate::{Observation, Result};
use culprit_model::NativeIdentity;
use culprit_protocol::CollectionStop;

pub use culprit_mysql_knowledge::thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};

pub fn bind_mariadb_thread_group(point: MariadbThreadGroup) -> Result<TelemetryRecord> {
    if !point.is_valid() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let counters = point.gauges().map(|(name, value)| {
        NativeCounterSample::gauge(
            name,
            value,
            CounterUnit::Count,
            MeasurementScope::Server,
            MARIADB_THREAD_POOL_GROUPS,
            name,
        )
    });
    let set = NativeCounterSet {
        identity: NativeIdentity::new(point.group.to_string())
            .qualified("configured_groups", point.group_count.to_string()),
        scope: MeasurementScope::Server,
        counters: counters.into(),
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    Ok(TelemetryRecord::Operational(crate::Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, set)?))
}

impl culprit_mysql_knowledge::thread_pool::RecordedThreadPoolGroup for crate::Observation {
    fn source(&self) -> &str {
        self.source.as_str()
    }

    fn group_identity(&self) -> Option<(&NativeIdentity, usize)> {
        let crate::ObservationBody::CounterSet(set) = &self.body else { return None };
        (set.scope == MeasurementScope::Server && self.key == set.key().ok()?)
            .then_some((&set.identity, set.counters.len()))
    }

    fn server_gauge(&self, name: &str) -> Option<u64> {
        let crate::ObservationBody::CounterSet(set) = &self.body else { return None };
        let gauge = set.counters.iter().find(|gauge| gauge.key == name)?;
        let MeasurementValue::Integer(text) = &gauge.value else { return None };
        let value = text.parse().ok()?;
        (gauge
            == &NativeCounterSample::gauge(
                name,
                value,
                CounterUnit::Count,
                MeasurementScope::Server,
                MARIADB_THREAD_POOL_GROUPS,
                name,
            ))
            .then_some(value)
    }
}
