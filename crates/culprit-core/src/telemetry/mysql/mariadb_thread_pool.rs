//! Exact group gauges reported by MariaDB's Unix thread pool.
use super::*;
use crate::MeasurementScope;

pub const MARIADB_THREAD_POOL_GROUPS: &str = "information_schema.thread_pool_groups";

/// A group ID is local to the server process. A resize changes the population over which requests are distributed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MariadbThreadGroup {
    pub group: u32,
    pub group_count: u32,
    pub active: u64,
    pub standby: u64,
    pub queued: u64,
    pub stalled: bool,
}

impl MariadbThreadGroup {
    pub fn into_record(self) -> Result<TelemetryRecord> {
        if self.group >= self.group_count {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let counters = [
            ("ACTIVE_THREADS", self.active),
            ("STANDBY_THREADS", self.standby),
            ("QUEUE_LENGTH", self.queued),
            ("IS_STALLED", u64::from(self.stalled)),
        ]
        .map(|(name, value)| {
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
            identity: NativeIdentity::new(self.group.to_string())
                .qualified("configured_groups", self.group_count.to_string()),
            scope: MeasurementScope::Server,
            counters: counters.into(),
            ratios: vec![],
            ratio_gaps: vec![],
            properties: Default::default(),
        };
        Ok(TelemetryRecord::Operational(crate::Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, set)?))
    }

    pub(crate) fn from_observation(header: &CollectionDescription, row: &crate::Observation) -> Option<Self> {
        let snapshot = header.observation.snapshot()?;
        let [scope] = snapshot.sources.as_slice() else { return None };
        if row.source != MARIADB_THREAD_POOL_GROUPS || scope.source != row.source || !scope.complete_scope {
            return None;
        }
        let crate::ObservationBody::CounterSet(set) = &row.body else { return None };
        let group: u32 = set.identity.id.parse().ok()?;
        let group_count: u32 = set.identity.qualifiers.get("configured_groups")?.parse().ok()?;
        if group_count != scope.records
            || snapshot.records != scope.records
            || group >= group_count
            || set.counters.len() != 4
        {
            return None;
        }
        let value = |name: &str| -> Option<u64> {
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
        };
        let stalled = match value("IS_STALLED")? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let identity = NativeIdentity::new(group.to_string()).qualified("configured_groups", group_count.to_string());
        (set.scope == MeasurementScope::Server && set.identity == identity && row.key == set.key().ok()?).then_some(
            Self {
                group,
                group_count,
                active: value("ACTIVE_THREADS")?,
                standby: value("STANDBY_THREADS")?,
                queued: value("QUEUE_LENGTH")?,
                stalled,
            },
        )
    }
}
